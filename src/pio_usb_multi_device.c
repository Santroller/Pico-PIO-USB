/**
 * Several USB devices on one PIO port, see pio_usb_multi_device.h.
 *
 * The packet handler follows pio_usb_device.c's, but finds the slot from the
 * token's address, checks the host's handshake before moving an IN transfer
 * on, and hands setups and completed transfers to the other core through a
 * queue rather than flags both cores would have to change.
 */

#include "pio_usb_multi_device.h"

#include <string.h>

#include "hardware/clocks.h"
#include "hardware/dma.h"
#include "hardware/irq.h"
#include "hardware/sync.h"
#include "pico/time.h"
#include "pio_usb.h"
#include "pio_usb_ll.h"
#include "usb_crc.h"

#pragma GCC push_options
#pragma GCC optimize("-O3")

typedef struct {
  // The address the slot answers on, PIO_USB_MDEV_ADDR_NONE when off the bus
  volatile uint8_t addr;
  // Taken on at the next control IN completing, PIO_USB_MDEV_ADDR_NONE if none
  volatile uint8_t pending_addr;
  // The second token byte expected for each endpoint at addr: CRC5 << 3 and
  // the endpoint's top three bits, like pio_usb_device.c's ep0_crc5_lut
  uint8_t crc5_lut[16];
  // Index + 1 into pio_usb_ep_pool for each endpoint and direction, 0 if closed
  volatile uint8_t ep[16][2];
} mdev_slot_t;

static mdev_slot_t slots[PIO_USB_MDEV_SLOT_CNT];
// Which pool entries a slot holds. Only changed on the core that sets slots up.
static uint32_t pool_used;
static bool initialized;

static uint8_t ack_encoded[5];
static uint8_t nak_encoded[5];
static uint8_t stall_encoded[5];

// The edge detector's first instruction, where it parks at every EOP until the
// flag is cleared, and the same without the wait. A host can start the data
// packet after a SETUP or OUT token as soon as the token's EOP ends (a PS3
// does, about a bit time later), well before the handler can release the
// detector, so for those tokens it doesn't park at all (see receive_token).
static uint16_t eop_park_instr;
static uint16_t eop_pass_instr;
// eop_pass_instr is in place, for the token being handled
static bool eop_passing;

#define EVENT_QUEUE_SIZE 32
static pio_usb_mdev_event_t event_queue[EVENT_QUEUE_SIZE];
static volatile uint8_t event_head; // written by the packet handler's core
static volatile uint8_t event_tail; // written by the consumer
static volatile uint32_t dropped_events;

static volatile uint32_t frame_count;
// Bumped for every packet, so a bus reset isn't mistaken for EOPs
static volatile uint32_t packet_count;

// What happened to each transaction, in order, for reading with a debugger.
// SOFs are only counted (frame_count), they'd flood it. Off unless
// PIO_USB_MDEV_TRACE is defined: it costs time in the packet handler.
#ifdef PIO_USB_MDEV_TRACE
enum {
  TRACE_IN_ACKED = 1,
  TRACE_IN_NO_ACK,   // aux: the handshake that came back, 0 for none
  TRACE_IN_NAK,
  TRACE_IN_STALL,
  TRACE_IN_NO_EP,
  TRACE_OUT_DONE,    // aux: the handshake we sent
  TRACE_OUT_FAILED,  // aux: the handshake we sent; nothing valid came in
  TRACE_SETUP_OK,
  TRACE_SETUP_BAD,   // aux: what receiving it returned
  TRACE_UNMATCHED,   // aux: the token's address
  TRACE_OTHER_PID,
  TRACE_REALIGN,     // pid: what came out; slot: bytes read; ep: 2nd byte; aux: 1st byte
  TRACE_BUS_RESET,   // the SE0 detector reset everything
  TRACE_SLOT_OFF,    // slot: which; the application took it off the bus
  TRACE_SLOT_ON,     // slot: which; aux: its address
};
typedef struct {
  uint8_t pid;
  uint8_t slot;
  uint8_t ep;
  uint8_t code;
  uint8_t aux;
  uint8_t frame; // low byte of frame_count
  uint16_t seq;
} mdev_trace_t;
#define TRACE_SIZE 128
volatile mdev_trace_t pio_usb_mdev_trace[TRACE_SIZE];
volatile uint32_t pio_usb_mdev_trace_head;
// Tokens for addresses that aren't ours: only counted, as another device's
// polling would fill the trace
volatile uint32_t pio_usb_mdev_unmatched;
// Routine NAKs, only counted, and packets that had already ended by the time
// the handler got to them (it was late, so the host heard nothing)
volatile uint32_t pio_usb_mdev_naks;
volatile uint32_t pio_usb_mdev_late;

static __always_inline void trace(uint8_t pid, uint8_t slot, uint8_t ep,
                                  uint8_t code, uint8_t aux) {
  uint32_t const head = pio_usb_mdev_trace_head;
  // Keeps the first TRACE_SIZE, which is where enumeration goes wrong, rather
  // than wrapping round to a flood of retries. Zero the head to start again.
  if (head >= TRACE_SIZE) {
    return;
  }
  volatile mdev_trace_t *t = &pio_usb_mdev_trace[head];
  t->pid = pid;
  t->slot = slot;
  t->ep = ep;
  t->code = code;
  t->aux = aux;
  t->frame = (uint8_t)frame_count;
  t->seq = (uint16_t)head;
  pio_usb_mdev_trace_head = head + 1;
}

// Packets whose SYNC had lost bits, put back in line by receive_token_realign
volatile uint32_t pio_usb_mdev_realigned;

// The last token's bytes, for the trace
static uint8_t last_token_raw[2];
static uint8_t last_token_len;

#define TRACE_COUNT(counter) ((counter)++)
#define TRACE_LAST_TOKEN(b1, b2) \
  do {                           \
    last_token_raw[0] = (b1);    \
    last_token_raw[1] = (b2);    \
  } while (0)
#define TRACE_LAST_TOKEN_LEN(len) (last_token_len = (len))
#else
#define trace(pid, slot, ep, code, aux) ((void)0)
#define TRACE_COUNT(counter) ((void)0)
#define TRACE_LAST_TOKEN(b1, b2) ((void)0)
#define TRACE_LAST_TOKEN_LEN(len) ((void)0)
#endif

// Bus reset tracking, only touched from pio_usb_mdev_poll()
static bool se0_seen;
static bool in_reset;
static uint32_t se0_start_us;
static uint32_t se0_packet_count;
// SE0 this long with no packets is a reset rather than EOPs. A reset is at
// least 10ms; an EOP is two bit times.
#define BUS_RESET_SE0_US 100
// Edge detector cycles to wait after our EOP releases it, as pio_usb_host.c's
#define RX_ARM_DELAY 7

// The packet handler keeps running while core 0 writes flash, so nothing it
// calls can be in flash, memcpy and memset included (the SDK's wrappers are)
static __always_inline void ram_copy(uint8_t *dst, const uint8_t *src,
                                     uint16_t len) {
  for (uint16_t i = 0; i < len; i++) {
    dst[i] = src[i];
  }
}

static void __no_inline_not_in_flash_func(push_event)(
    uint8_t type, uint8_t slot, uint8_t ep_addr, uint16_t len,
    const uint8_t *setup) {
  uint8_t const head = event_head;
  uint8_t const next = (head + 1) % EVENT_QUEUE_SIZE;
  if (next == event_tail) {
    dropped_events++;
    return;
  }
  pio_usb_mdev_event_t *event = &event_queue[head];
  event->type = type;
  event->slot = slot;
  event->ep_addr = ep_addr;
  event->len = len;
  for (int i = 0; i < 8; i++) {
    event->setup[i] = setup ? setup[i] : 0;
  }
  __dmb();
  event_head = next;
}

bool pio_usb_mdev_pop_event(pio_usb_mdev_event_t *event) {
  uint8_t const tail = event_tail;
  if (tail == event_head) {
    return false;
  }
  __dmb();
  *event = event_queue[tail];
  __dmb();
  event_tail = (tail + 1) % EVENT_QUEUE_SIZE;
  return true;
}

uint32_t pio_usb_mdev_dropped_events(void) { return dropped_events; }
uint32_t pio_usb_mdev_frame_count(void) { return frame_count; }
bool pio_usb_mdev_initialized(void) { return initialized; }

static void __no_inline_not_in_flash_func(update_crc5_lut)(mdev_slot_t *slot,
                                                          uint8_t addr) {
  for (int epnum = 0; epnum < 16; epnum++) {
    uint16_t const dat = (addr & 0x7f) | (epnum << 7);
    uint8_t const crc = calc_usb_crc5(dat);
    slot->crc5_lut[epnum] = (crc << 3) | ((epnum >> 1) & 0x07);
  }
}

static __always_inline endpoint_t *slot_endpoint(uint8_t slot, uint8_t ep_num,
                                                 bool in) {
  uint8_t const id = slots[slot].ep[ep_num & 0x0f][in ? 1 : 0];
  return id ? PIO_USB_ENDPOINT(id - 1) : NULL;
}

static __always_inline endpoint_t *slot_endpoint_by_address(uint8_t slot,
                                                            uint8_t ep_addr) {
  return slot_endpoint(slot, ep_addr & 0x0f, (ep_addr & 0x80) != 0);
}

//--------------------------------------------------------------------+
// Packet handler
//--------------------------------------------------------------------+

// Puts the NRZI decoder back at its start, where it reloads its bit stuffing
// count, with its line state cleared. A plain restart leaves its PC where it
// was, and a stale count has it drop the next packet's first bits as stuffing.
static __always_inline void reset_decoder(pio_port_t *pp) {
  pio_sm_exec(pp->pio_usb_rx, pp->sm_rx, pp->rx_reset_instr);
  pio_sm_exec(pp->pio_usb_rx, pp->sm_rx, pp->rx_reset_instr2);
  pio_sm_restart(pp->pio_usb_rx, pp->sm_rx);
}

static __always_inline void restart_usb_receiver(pio_port_t *pp) {
  reset_decoder(pp);
  pp->pio_usb_rx->irq = IRQ_RX_ALL_MASK;
}

static __always_inline void wait_receive_complete(pio_port_t *pp) {
  // Bounded, as a packet with no EOP would otherwise hang the handler
  uint32_t const start = get_time_us_32();
  while ((pp->pio_usb_rx->irq & IRQ_RX_COMP_MASK) == 0) {
    if (get_time_us_32() - start > 50) {
      break;
    }
  }
  pio_sm_clear_fifos(pp->pio_usb_rx, pp->sm_rx);
}

static __always_inline uint8_t rx_byte(pio_port_t *pp) {
  return pio_sm_get(pp->pio_usb_rx, pp->sm_rx) >> 24;
}

// The bit where a SYNC ends, in the bytes as they came in (LSB first): its
// final 1 after a run of 0s. The bits before it can be wrong (the decoder
// catching the packet's start late) or missing (a hub in front of us dropped
// them); the PID starts on the next bit either way. -1 if there isn't one.
static __always_inline int8_t sync_end(uint8_t first) {
  for (int8_t j = 2; j < 8; j++) {
    if (((first >> j) & 1) && !((first >> (j - 1)) & 1) &&
        !((first >> (j - 2)) & 1)) {
      return j;
    }
  }
  return -1;
}

// A token whose SYNC didn't end on the byte boundary: waits for its EOP, takes
// the decoder's partial last byte when the stream is short, and reads PID and
// bytes from where the SYNC really ended. Its slot's CRC5 lookup checks the
// result. Returns the PID, 0 if it can't be made sense of.
static uint8_t __no_inline_not_in_flash_func(receive_token_realign)(
    pio_port_t *pp, uint8_t *raw, uint8_t idx, uint8_t *b1, uint8_t *b2) {
  PIO pio = pp->pio_usb_rx;
  uint const sm = pp->sm_rx;
  for (uint32_t guard = 0; (pio->irq & IRQ_RX_COMP_MASK) == 0 && guard < 4000;
       guard++) {
    if (idx < 4 && pio_sm_get_rx_fifo_level(pio, sm)) {
      raw[idx++] = rx_byte(pp);
    }
  }
  while (idx < 4 && pio_sm_get_rx_fifo_level(pio, sm)) {
    raw[idx++] = rx_byte(pp);
  }
  int8_t const j = idx > 0 ? sync_end(raw[0]) : -1;
  if (j < 0 || idx < 3) {
    trace(0, idx, idx > 1 ? raw[1] : 0, TRACE_REALIGN, idx > 0 ? raw[0] : 0);
    return 0;
  }
  uint32_t stream = raw[0] | ((uint32_t)raw[1] << 8) | ((uint32_t)raw[2] << 16);
  uint8_t partial_raw = 0xee;
  if (idx == 4) {
    stream |= (uint32_t)raw[3] << 24;
  } else if (j < 7) {
    // The SYNC ended j + 1 bits early, so the last byte is j + 1 bits short of
    // being pushed: push it, its bits arrive at the top of the byte
    pio_sm_exec(pio, sm, pio_encode_push(false, false));
    if (pio_sm_get_rx_fifo_level(pio, sm)) {
      uint8_t const m = (uint8_t)(j + 1);
      partial_raw = rx_byte(pp);
      uint8_t const partial = (uint8_t)(partial_raw >> (8 - m));
      stream |= (uint32_t)partial << 24;
    }
  }
  uint8_t const pid = (uint8_t)(stream >> (j + 1));
  if ((uint8_t)((pid >> 4) ^ (pid & 0x0f)) != 0x0f) {
    trace(0, idx, raw[1], TRACE_REALIGN, raw[0]);
    return 0;
  }
  *b1 = (uint8_t)(stream >> (j + 9));
  *b2 = (uint8_t)(stream >> (j + 17));
  TRACE_COUNT(pio_usb_mdev_realigned);
  // pid field: the partial byte as pushed (0xee: none); slot: j; ep: raw[2]
  if (pid != USB_PID_SOF) {
    trace(partial_raw, (uint8_t)j, raw[2], TRACE_REALIGN, raw[0]);
  }
  return pid;
}

// Reads a whole token: returns its PID with its two bytes in *b1 and *b2, or 0
// if it isn't one, or it ended before the handler got to it. An intact SYNC
// returns at the token's last byte, before its EOP, to leave the turnaround
// for the reply.
static __always_inline uint8_t receive_token(pio_port_t *pp, uint8_t *b1,
                                             uint8_t *b2) {
  PIO pio = pp->pio_usb_rx;
  uint const sm = pp->sm_rx;
  uint8_t raw[4];
  uint8_t idx = 0;
  if (pio->irq & IRQ_RX_COMP_MASK) {
    // The host has probably given up on this one already
    pio_sm_clear_fifos(pio, sm);
    return 0;
  }
  while ((pio->irq & IRQ_RX_COMP_MASK) == 0) {
    if (pio_sm_get_rx_fifo_level(pio, sm)) {
      raw[idx++] = rx_byte(pp);
      if (idx == 2 && (raw[0] & 0xe0) == USB_SYNC &&
          (raw[1] == USB_PID_SETUP || raw[1] == USB_PID_OUT)) {
        // A data packet follows: the detector goes straight on from this
        // token's EOP to the data's first edge, as the token's last two bytes
        // and EOP are still to come. rearm_for_data() puts the park back.
        pio->instr_mem[pp->offset_eop] = eop_pass_instr;
        eop_passing = true;
      }
      if (idx == 4) {
        break;
      }
    }
  }
  // The last byte lands with the EOP, so it can still be waiting
  while (idx < 4 && pio_sm_get_rx_fifo_level(pio, sm)) {
    raw[idx++] = rx_byte(pp);
  }
  // The SYNC ended on the byte boundary (its first bits can still be off),
  // so the PID and bytes are where they should be
  if (idx == 4 && (raw[0] & 0xe0) == USB_SYNC) {
    *b1 = raw[2];
    *b2 = raw[3];
    return raw[1];
  }
  return receive_token_realign(pp, raw, idx, b1, b2);
}

// Finds the slot a token is for: returns the endpoint number, with the slot in
// *slot_out, or -1 if it's for none of them or its CRC5 doesn't match.
static __always_inline int8_t match_token(uint8_t b1, uint8_t b2,
                                          uint8_t *slot_out) {
  TRACE_LAST_TOKEN(b1, b2);
  uint8_t const addr = b1 & 0x7f;
  uint8_t const ep = (uint8_t)((b1 >> 7) | ((b2 & 0x07) << 1));
  for (uint8_t s = 0; s < PIO_USB_MDEV_SLOT_CNT; s++) {
    if (slots[s].addr == addr) {
      if (slots[s].crc5_lut[ep] != b2) {
        return -1;
      }
      *slot_out = s;
      return (int8_t)ep;
    }
  }
  return -1;
}

// Leaves the interrupt pending only for a packet that has already started
static __always_inline void clear_stale_irq(pio_port_t *pp) {
  if ((pp->pio_usb_rx->irq & IRQ_RX_START_MASK) == 0) {
    irq_clear(pp->device_rx_irq_num);
  }
}

// Ready for the next packet once the last one has ended. The edge detector
// parks itself at every EOP until its flag is cleared, and the next packet (an
// ACK, or the host's next token) can start a few bit times later: released
// late, it catches that packet mid SYNC and every bit of it comes in shifted.
// So release it first, then reset the decoder, which isn't triggered until the
// detector sees the next packet's first edge.
static __always_inline void finish_transaction(pio_port_t *pp) {
  pp->pio_usb_rx->irq = IRQ_RX_ALL_MASK;
  reset_decoder(pp);
  pio_sm_clear_fifos(pp->pio_usb_rx, pp->sm_rx);
  clear_stale_irq(pp);
}

static __always_inline void transfer_completed(uint8_t slot, uint8_t ep_addr,
                                               endpoint_t *ep) {
  push_event(PIO_USB_MDEV_EVENT_XFER_COMPLETE, slot, ep_addr, ep->actual_len,
             NULL);
}

static __always_inline void handle_in(pio_port_t *pp, uint8_t b1, uint8_t b2) {
  uint8_t slot;
  int8_t const ep_num = match_token(b1, b2, &slot);
  endpoint_t *ep = ep_num < 0 ? NULL : slot_endpoint(slot, ep_num, true);
  if (!ep) {
    // Not ours, or nothing open: stay quiet, as for another device's address
    wait_receive_complete(pp);
    finish_transaction(pp);
    if (ep_num < 0) {
      TRACE_COUNT(pio_usb_mdev_unmatched);
    } else {
      trace(USB_PID_IN, slot, ep_num, TRACE_IN_NO_EP, 0);
    }
    return;
  }

  //
  // time critical start
  //
  if (ep->has_transfer) {
    pio_usb_bus_usb_transfer_park_arm_rx(pp, ep->buffer, ep->encoded_data_len);
    uint8_t const handshake = pio_usb_bus_wait_handshake(pp);
    //
    // time critical end
    //
    finish_transaction(pp);

    trace(USB_PID_IN, slot, ep_num,
          handshake == USB_PID_ACK ? TRACE_IN_ACKED : TRACE_IN_NO_ACK, handshake);
    // Without an ACK the host didn't get it, and will ask again: send the
    // same packet, with the same toggle
    if (handshake == USB_PID_ACK) {
      if (ep_num == 0 && slots[slot].pending_addr != PIO_USB_MDEV_ADDR_NONE) {
        uint8_t const addr = slots[slot].pending_addr;
        slots[slot].pending_addr = PIO_USB_MDEV_ADDR_NONE;
        update_crc5_lut(&slots[slot], addr);
        slots[slot].addr = addr;
      }
      uint16_t const xact_len = pio_usb_ll_get_transaction_len(ep);
      if (!pio_usb_ll_transfer_continue(ep, xact_len)) {
        transfer_completed(slot, 0x80 | ep_num, ep);
      }
    }
  } else {
    bool const stalled = ep->stalled;
    // Like a data reply: the receiver is parked while the handshake goes out
    // and released by the PIO at its EOP, so nothing needs resetting after it,
    // and the host's next token is caught from its first bit
    pio_usb_bus_usb_transfer_park_arm_rx(
        pp, stalled ? stall_encoded : nak_encoded, sizeof(nak_encoded));
    clear_stale_irq(pp);
    if (stalled) {
      trace(USB_PID_IN, slot, ep_num, TRACE_IN_STALL, 0);
    } else {
      TRACE_COUNT(pio_usb_mdev_naks);
    }
  }
}

// After a SETUP or OUT token, the host's data packet follows within a few bit
// times. The edge detector parks itself at every EOP until the EOP flag is
// cleared, so that it doesn't take our own replies for the host's packets.
static __always_inline void rearm_for_data(pio_port_t *pp) {
  PIO pio = pp->pio_usb_rx;
  io_rw_32 *irq = &pio->irq;
  // Bounded without the timer, a read of which costs more than it's worth here
  for (uint32_t guard = 0; (*irq & IRQ_RX_COMP_MASK) == 0; guard++) {
    if (guard > 4000) {
      break;
    }
  }
  if (eop_passing) {
    // The detector went on from the token's EOP without parking, and may have
    // started on the data already, so its START stays: only the token's EOP
    // flag is cleared, and the park is back in place for the data's EOP, which
    // holds the detector while the handshake goes out. The decoder isn't reset
    // (there's no time to); what the EOP left in it is before the SYNC, which
    // mdev_receive_data() looks for.
    pio->instr_mem[pp->offset_eop] = eop_park_instr;
    eop_passing = false;
    *irq = IRQ_RX_COMP_MASK;
    return;
  }
  // Release first: until then the detector misses the data packet's edges, and
  // a PS5 starts its data packet soon enough after the token that releasing it
  // after the decoder reset lost the first two bits of the SYNC. The decoder
  // can't be triggered before the data's first edge, which the reset is done
  // well ahead of.
  *irq = IRQ_RX_ALL_MASK;
  reset_decoder(pp);
  pio_sm_clear_fifos(pio, pp->sm_rx);
}

// The bit where a SYNC ends in the first bits of a packet as they came in:
// its final 1, after at least two 0s. Bits before the SYNC (the decoder
// clocked by the last EOP) or missing from its start (the detector caught the
// packet late) leave it somewhere other than bit 7. -1 if there isn't one.
static __always_inline int8_t data_sync_end(uint32_t bits) {
  for (int8_t j = 2; j < 14; j++) {
    // Bit j set, the two before it clear
    if (((bits >> (j - 2)) & 7) == 4) {
      return j;
    }
  }
  return -1;
}

// What the USB CRC16 comes to over a packet's data and its CRC when they check
#define USB_CRC16_RESIDUAL 0xb001

// Receives the host's data packet after a SETUP or OUT token and answers it
// with handshake if its CRC checks (USB_PID_ACK), or regardless (NAK, STALL),
// or not at all (0). Like pio_usb_bus_receive_packet_and_handshake(), but
// lines the bytes up on where the SYNC really ended, so a packet whose start
// the decoder caught off by a few bits still comes in. The packet goes in
// usb_rx_buffer from [1] (the PID) with a SYNC at [0]. Returns the number of
// data bytes, -1 if nothing valid came in.
//
// A PS3 waits only so long for the handshake, so the loop that takes the bytes
// is kept to what the CRC needs: with more in it, it took longer than a byte
// lasts, fell behind, and the ACK came too late.
static int __no_inline_not_in_flash_func(mdev_receive_data)(pio_port_t *pp,
                                                            uint8_t handshake) {
  PIO const pio = pp->pio_usb_rx;
  uint const sm = pp->sm_rx;
  uint8_t *const buf = pp->usb_rx_buffer;
  uint16_t const buf_len = sizeof(pp->usb_rx_buffer);
  uint32_t const level_shift = PIO_FLEVEL_RX0_LSB + sm * (PIO_FLEVEL_RX1_LSB - PIO_FLEVEL_RX0_LSB);
  io_ro_32 *const rxf = &pio->rxf[sm];

  // The handshake timeout (16 bit times), with the timer's granularity
  uint32_t const rx_start = get_time_us_32();
  while ((pio->irq & IRQ_RX_START_MASK) == 0) {
    if (get_time_us_32() - rx_start > 3) {
      return -1;
    }
  }

  // The SYNC and PID, from the first three bytes: the SYNC can end as late as
  // bit 13, with the PID after it
  uint8_t raw[3] = {0xee, 0xee, 0xee};
  uint32_t acc = 0; // bits not yet taken, the oldest at bit 0
  uint32_t nbits = 0;
  bool ok = false;
  while (nbits < 24) {
    if ((pio->flevel >> level_shift) & 0xfu) {
      uint8_t const data = (uint8_t)(*rxf >> 24);
      raw[nbits / 8] = data;
      acc |= (uint32_t)data << nbits;
      nbits += 8;
    } else if ((pio->irq & IRQ_RX_COMP_MASK) != 0 ||
               get_time_us_32() - rx_start > 20) {
      break;
    }
  }
  if (nbits == 24) {
    int8_t const j = data_sync_end(acc);
    uint8_t const pid = (uint8_t)(acc >> (j + 1));
    if (j >= 0 && (uint8_t)((pid >> 4) ^ (pid & 0x0f)) == 0x0f) {
      acc >>= j + 1;
      nbits -= j + 1;
      buf[0] = USB_SYNC;
      buf[1] = pid;
      acc >>= 8;
      nbits -= 8;
      ok = true;
    }
  }

  uint16_t idx = 2; // where the next byte goes
  uint16_t crc = 0xffff;
  uint16_t crc_prev = 0xffff;
  uint8_t last = 0;
  // Whatever is already whole
  while (ok && nbits >= 8) {
    last = (uint8_t)acc;
    acc >>= 8;
    nbits -= 8;
    buf[idx++] = last;
    crc_prev = crc;
    crc = update_usb_crc16(crc, last);
  }

  // Polls without a byte coming, about 7us' worth: the host has gone
  uint32_t idle = 0;
  while (1) {
    if ((pio->flevel >> level_shift) & 0xfu) {
      uint32_t const data = *rxf >> 24;
      idle = 0;
      if (!ok) {
        continue;
      }
      acc |= data << nbits;
      last = (uint8_t)acc;
      acc >>= 8;
      if (idx < buf_len) {
        buf[idx] = last;
      }
      idx++;
      crc_prev = crc;
      crc = update_usb_crc16(crc, last);
    } else if ((pio->irq & IRQ_RX_COMP_MASK) != 0) {
      // Timing critical from here: the handshake must start within 7.5 bit
      // times of the EOP
      bool match = ok && crc == USB_CRC16_RESIDUAL;
      if (ok && !match && nbits && idx >= 3) {
        // Unless what's left over is the EOP's (the whole bytes check), the
        // packet's last bits are still in the decoder, short of a byte, with
        // the CRC's low byte the last whole one
        uint16_t const want = crc_prev ^ 0xffff;
        uint8_t const left = (uint8_t)((1u << nbits) - 1);
        if (nbits >= 4) {
          // Fetching the rest takes too long to answer in time, and at least
          // 12 of the CRC's 16 bits already check, so the rest are taken as
          // read
          match = last == (uint8_t)want && (acc & left) == ((want >> 8) & left);
          if (match && idx < buf_len) {
            buf[idx] = (uint8_t)(want >> 8);
          }
        } else {
          // Too few to go on: the rest sit at the top of what a push gives.
          // There can be one more after them, clocked in by the EOP, so both
          // are tried.
          uint8_t const need = (uint8_t)(8 - nbits);
          pio_sm_exec(pio, sm, pio_encode_push(false, false));
          uint32_t guard = 0;
          while (!((pio->flevel >> level_shift) & 0xfu) && guard++ < 16) {
          }
          uint8_t const top = ((pio->flevel >> level_shift) & 0xfu)
                                  ? (uint8_t)(*rxf >> 24)
                                  : 0;
          uint8_t const mask = (uint8_t)((1u << need) - 1);
          for (uint8_t extra = 0; extra < 2 && !match; extra++) {
            uint8_t const b =
                (uint8_t)(acc | (((top >> (8 - need - extra)) & mask) << nbits));
            if (last == (uint8_t)want && b == (uint8_t)(want >> 8)) {
              match = true;
              if (idx < buf_len) {
                buf[idx] = b;
              }
            }
          }
        }
        idx++;
      }
      if (handshake == USB_PID_ACK) {
        // Never ACK a packet longer than the buffer: bytes were dropped
        if (match && idx >= 4 && idx <= buf_len) {
          pio_usb_bus_usb_transfer(pp, ack_encoded, sizeof(ack_encoded));
          return idx - 4;
        }
      } else if (handshake == 0) {
        // No handshake; data is taken only if it checks
        if (match && idx >= 4 && idx <= buf_len &&
            (buf[1] == USB_PID_DATA0 || buf[1] == USB_PID_DATA1)) {
          return idx - 4;
        }
      } else {
        pio_usb_bus_usb_transfer(
            pp, handshake == USB_PID_NAK ? nak_encoded : stall_encoded,
            sizeof(nak_encoded));
      }
      break;
    } else if (++idle > 1000 || get_time_us_32() - rx_start > 1200) {
      // No EOP: the host has gone, or the line is babbling
      break;
    }
  }
  if (!ok) {
    // For the trace: the bytes as they came in
    buf[0] = raw[0];
    buf[1] = raw[1];
    buf[2] = raw[2];
  }
  return -1;
}

static __always_inline void handle_out(pio_port_t *pp, bool setup, uint8_t b1,
                                       uint8_t b2) {
  // Before anything else: the data packet is already on its way
  rearm_for_data(pp);
  uint8_t slot;
  int8_t const ep_num = match_token(b1, b2, &slot);
  if (ep_num < 0) {
    // The data packet that follows is someone else's too, and is dropped as an
    // unknown token
    clear_stale_irq(pp);
    if (setup) {
      // A setup we couldn't place is worth seeing, it's what enumeration starts with
      trace(USB_PID_SETUP, last_token_len, last_token_raw[1], TRACE_UNMATCHED,
            last_token_raw[0]);
    } else {
      TRACE_COUNT(pio_usb_mdev_unmatched);
    }
    return;
  }

  endpoint_t *ep = slot_endpoint(slot, ep_num, false);
  uint8_t handshake;
  if (setup) {
    // A setup is always taken
    handshake = USB_PID_ACK;
  } else if (!ep) {
    // No handshake, so the host times out as it would for a missing device
    handshake = 0;
  } else if (ep->stalled) {
    handshake = USB_PID_STALL;
  } else {
    handshake = ep->has_transfer ? USB_PID_ACK : USB_PID_NAK;
  }

  // Marked, so the trace can tell nothing arriving from something arriving bad
  pp->usb_rx_buffer[0] = pp->usb_rx_buffer[1] = pp->usb_rx_buffer[2] = 0xee;
  int res = mdev_receive_data(pp, handshake);
  uint8_t const *data = pp->usb_rx_buffer + 2;
  if (setup) {
    if (res == 8) {
      trace(USB_PID_SETUP, slot, ep_num, TRACE_SETUP_OK, (uint8_t)res);
    } else {
      // pid field: first data byte; slot: the SYNC byte; ep: the PID byte
      trace(pp->usb_rx_buffer[2], pp->usb_rx_buffer[0], pp->usb_rx_buffer[1],
            TRACE_SETUP_BAD, (uint8_t)res);
    }
  } else {
    trace(USB_PID_OUT, slot, ep_num, res >= 0 ? TRACE_OUT_DONE : TRACE_OUT_FAILED,
          handshake);
  }

  if (setup) {
    if (res == 8) {
      // The setup ends whatever control transfer was going on. Data and status
      // stages both start on DATA1.
      endpoint_t *ep0[2] = {slot_endpoint(slot, 0, false),
                            slot_endpoint(slot, 0, true)};
      for (int i = 0; i < 2; i++) {
        if (ep0[i]) {
          ep0[i]->has_transfer = false;
          ep0[i]->stalled = false;
          ep0[i]->data_id = 1;
        }
      }
      push_event(PIO_USB_MDEV_EVENT_SETUP, slot, 0, 8, data);
    }
  } else if (ep && handshake == USB_PID_ACK && res >= 0 && ep->has_transfer) {
    // Never copy more than the transaction has room for, whatever the host sent
    uint16_t const xact_len = pio_usb_ll_get_transaction_len(ep);
    if ((uint16_t)res > xact_len) {
      res = xact_len;
    }
    ram_copy(ep->app_buf, data, res);
    if (!pio_usb_ll_transfer_continue(ep, res)) {
      transfer_completed(slot, ep_num, ep);
    }
  }

  finish_transaction(pp);
}

static void __no_inline_not_in_flash_func(mdev_packet_handler)(void) {
  pio_port_t *pp = PIO_USB_PIO_PORT(0);
  packet_count++;

  uint8_t b1 = 0, b2 = 0;
  uint8_t const token = receive_token(pp, &b1, &b2);
  TRACE_LAST_TOKEN_LEN(token ? 3 : 0);
  if (token == USB_PID_IN) {
    handle_in(pp, b1, b2);
  } else if (token == USB_PID_OUT) {
    handle_out(pp, false, b1, b2);
  } else if (token == USB_PID_SETUP) {
    handle_out(pp, true, b1, b2);
  } else {
    if (eop_passing) {
      // Looked like a SETUP or OUT, but didn't come in as one
      pp->pio_usb_rx->instr_mem[pp->offset_eop] = eop_park_instr;
      eop_passing = false;
    }
    if (token == USB_PID_SOF) {
      frame_count++;
    } else if (token == 0) {
      TRACE_COUNT(pio_usb_mdev_late);
    } else {
      trace(token, last_token_len, b2, TRACE_OTHER_PID, b1);
    }
    wait_receive_complete(pp);
    finish_transaction(pp);
  }
}

//--------------------------------------------------------------------+
// Slots and endpoints
//--------------------------------------------------------------------+

static int8_t pool_alloc(void) {
  for (int8_t i = 0; i < PIO_USB_EP_POOL_CNT; i++) {
    if (!(pool_used & (1u << i))) {
      pool_used |= 1u << i;
      memset(PIO_USB_ENDPOINT(i), 0, sizeof(endpoint_t));
      return i;
    }
  }
  return -1;
}

static void close_endpoint(mdev_slot_t *slot, uint8_t num, uint8_t dir) {
  uint8_t const id = slot->ep[num][dir];
  if (!id) {
    return;
  }
  // Off the slot before the entry is reused
  slot->ep[num][dir] = 0;
  __dmb();
  endpoint_t *ep = PIO_USB_ENDPOINT(id - 1);
  ep->has_transfer = false;
  pool_used &= ~(1u << (id - 1));
}

static bool open_endpoint(uint8_t slot_idx, uint8_t ep_addr, uint8_t attr,
                          uint16_t size, uint8_t interval) {
  mdev_slot_t *slot = &slots[slot_idx];
  uint8_t const num = ep_addr & 0x0f;
  uint8_t const dir = (ep_addr & 0x80) ? 1 : 0;
  close_endpoint(slot, num, dir);
  int8_t const idx = pool_alloc();
  if (idx < 0) {
    return false;
  }
  endpoint_t *ep = PIO_USB_ENDPOINT(idx);
  ep->root_idx = 0;
  ep->ep_num = ep_addr;
  ep->size = size;
  ep->attr = attr;
  ep->interval = interval;
  ep->is_tx = dir == 1; // a device's IN is what it sends
  ep->data_id = 0;
  __dmb();
  slot->ep[num][dir] = idx + 1;
  return true;
}

static void reset_control_endpoints(uint8_t slot_idx) {
  for (int dir = 0; dir < 2; dir++) {
    endpoint_t *ep = slot_endpoint(slot_idx, 0, dir == 1);
    if (ep) {
      ep->has_transfer = false;
      ep->stalled = false;
      ep->data_id = 0;
    }
  }
}

void pio_usb_mdev_endpoint_close_all(uint8_t slot_idx) {
  if (slot_idx >= PIO_USB_MDEV_SLOT_CNT) {
    return;
  }
  for (uint8_t num = 1; num < 16; num++) {
    close_endpoint(&slots[slot_idx], num, 0);
    close_endpoint(&slots[slot_idx], num, 1);
  }
}

void pio_usb_mdev_slot_disable(uint8_t slot_idx) {
  if (slot_idx >= PIO_USB_MDEV_SLOT_CNT) {
    return;
  }
  if (slots[slot_idx].addr != PIO_USB_MDEV_ADDR_NONE) {
    trace(0, slot_idx, 0, TRACE_SLOT_OFF, slots[slot_idx].addr);
  }
  mdev_slot_t *slot = &slots[slot_idx];
  slot->addr = PIO_USB_MDEV_ADDR_NONE;
  slot->pending_addr = PIO_USB_MDEV_ADDR_NONE;
  __dmb();
  for (uint8_t num = 0; num < 16; num++) {
    close_endpoint(slot, num, 0);
    close_endpoint(slot, num, 1);
  }
}

void pio_usb_mdev_slot_enable(uint8_t slot_idx, uint8_t addr) {
  if (slot_idx >= PIO_USB_MDEV_SLOT_CNT) {
    return;
  }
  pio_usb_mdev_slot_disable(slot_idx);
  mdev_slot_t *slot = &slots[slot_idx];
  open_endpoint(slot_idx, 0x00, 0, PIO_USB_EP_SIZE, 0);
  open_endpoint(slot_idx, 0x80, 0, PIO_USB_EP_SIZE, 0);
  update_crc5_lut(slot, addr);
  __dmb();
  slot->addr = addr;
  trace(0, slot_idx, 0, TRACE_SLOT_ON, addr);
}

uint8_t pio_usb_mdev_slot_address(uint8_t slot_idx) {
  return slot_idx < PIO_USB_MDEV_SLOT_CNT ? slots[slot_idx].addr
                                          : PIO_USB_MDEV_ADDR_NONE;
}

void pio_usb_mdev_set_address(uint8_t slot_idx, uint8_t addr) {
  if (slot_idx < PIO_USB_MDEV_SLOT_CNT) {
    slots[slot_idx].pending_addr = addr;
  }
}

bool pio_usb_mdev_endpoint_open(uint8_t slot_idx, uint8_t const *desc_endpoint) {
  if (slot_idx >= PIO_USB_MDEV_SLOT_CNT) {
    return false;
  }
  const endpoint_descriptor_t *d = (const endpoint_descriptor_t *)desc_endpoint;
  uint16_t const size = d->max_size[0] | (d->max_size[1] << 8);
  if (size > PIO_USB_EP_SIZE) {
    return false;
  }
  return open_endpoint(slot_idx, d->epaddr, d->attr, size, d->interval);
}

bool pio_usb_mdev_transfer(uint8_t slot_idx, uint8_t ep_addr, uint8_t *buffer,
                           uint16_t len) {
  if (slot_idx >= PIO_USB_MDEV_SLOT_CNT) {
    return false;
  }
  endpoint_t *ep = slot_endpoint_by_address(slot_idx, ep_addr);
  return ep && pio_usb_ll_transfer_start(ep, buffer, len);
}

bool pio_usb_mdev_busy(uint8_t slot_idx, uint8_t ep_addr) {
  if (slot_idx >= PIO_USB_MDEV_SLOT_CNT) {
    return false;
  }
  endpoint_t *ep = slot_endpoint_by_address(slot_idx, ep_addr);
  return ep && ep->has_transfer;
}

void pio_usb_mdev_stall(uint8_t slot_idx, uint8_t ep_addr) {
  if (slot_idx >= PIO_USB_MDEV_SLOT_CNT) {
    return;
  }
  endpoint_t *ep = slot_endpoint_by_address(slot_idx, ep_addr);
  if (ep) {
    ep->has_transfer = false;
    ep->stalled = true;
  }
}

void pio_usb_mdev_clear_stall(uint8_t slot_idx, uint8_t ep_addr) {
  if (slot_idx >= PIO_USB_MDEV_SLOT_CNT) {
    return;
  }
  endpoint_t *ep = slot_endpoint_by_address(slot_idx, ep_addr);
  if (ep) {
    ep->data_id = 0;
    ep->stalled = false;
  }
}

bool pio_usb_mdev_stalled(uint8_t slot_idx, uint8_t ep_addr) {
  if (slot_idx >= PIO_USB_MDEV_SLOT_CNT) {
    return false;
  }
  endpoint_t *ep = slot_endpoint_by_address(slot_idx, ep_addr);
  return ep && ep->stalled;
}

//--------------------------------------------------------------------+
// Bus
//--------------------------------------------------------------------+

static void __no_inline_not_in_flash_func(bus_reset)(void) {
  trace(0, 0, 0, TRACE_BUS_RESET, 0);
  // Everything behind the hub goes with it, and the hub starts over at 0
  for (uint8_t s = 1; s < PIO_USB_MDEV_SLOT_CNT; s++) {
    slots[s].addr = PIO_USB_MDEV_ADDR_NONE;
    slots[s].pending_addr = PIO_USB_MDEV_ADDR_NONE;
  }
  for (int i = 0; i < PIO_USB_EP_POOL_CNT; i++) {
    PIO_USB_ENDPOINT(i)->has_transfer = false;
  }
  slots[0].pending_addr = PIO_USB_MDEV_ADDR_NONE;
  reset_control_endpoints(0);
  update_crc5_lut(&slots[0], 0);
  slots[0].addr = 0;

  push_event(PIO_USB_MDEV_EVENT_BUS_RESET, 0, 0, 0, NULL);
}

void __no_inline_not_in_flash_func(pio_usb_mdev_poll)(void) {
  if (!initialized) {
    return;
  }
  root_port_t *root = PIO_USB_ROOT_PORT(0);
  if (pio_usb_bus_get_line_state(root) != PORT_PIN_SE0) {
    if (in_reset) {
      // Reset over, ready for the hub's enumeration
      pio_port_t *pp = PIO_USB_PIO_PORT(0);
      restart_usb_receiver(pp);
      pio_sm_set_enabled(pp->pio_usb_rx, pp->sm_eop, true);
    }
    se0_seen = false;
    in_reset = false;
    return;
  }
  uint32_t const now = get_time_us_32();
  uint32_t const packets = packet_count;
  if (!se0_seen || packets != se0_packet_count) {
    se0_seen = true;
    se0_start_us = now;
    se0_packet_count = packets;
    return;
  }
  if (!in_reset && now - se0_start_us >= BUS_RESET_SE0_US) {
    in_reset = true;
    bus_reset();
  }
}

bool pio_usb_mdev_init(const pio_usb_configuration_t *c) {
  pio_port_t *pp = PIO_USB_PIO_PORT(0);
  root_port_t *root = PIO_USB_ROOT_PORT(0);

  memset(slots, 0, sizeof(slots));
  for (uint8_t s = 0; s < PIO_USB_MDEV_SLOT_CNT; s++) {
    slots[s].addr = PIO_USB_MDEV_ADDR_NONE;
    slots[s].pending_addr = PIO_USB_MDEV_ADDR_NONE;
  }
  pool_used = 0;
  memset(pio_usb_ep_pool, 0, sizeof(pio_usb_ep_pool));
  event_head = event_tail = 0;
  dropped_events = 0;
  frame_count = 0;
  packet_count = 0;
  se0_seen = in_reset = false;

  pio_usb_bus_init(pp, c, root);
  // The pull-up on D+ that tells the host we're here is external
  gpio_disable_pulls(root->pin_dp);
  gpio_disable_pulls(root->pin_dm);
  root->mode = PIO_USB_MODE_DEVICE;

  float const cpu_freq = (float)clock_get_hz(clk_sys);
  pio_calculate_clkdiv_from_float(cpu_freq / 48000000,
                                  &pp->clk_div_fs_tx.div_int,
                                  &pp->clk_div_fs_tx.div_frac);
  pio_calculate_clkdiv_from_float(cpu_freq / 96000000,
                                  &pp->clk_div_fs_rx.div_int,
                                  &pp->clk_div_fs_rx.div_frac);

  pio_sm_set_jmp_pin(pp->pio_usb_rx, pp->sm_rx, root->pin_dp);
  pio_sm_set_enabled(pp->pio_usb_rx, pp->sm_rx, false);
  SM_SET_CLKDIV_MAXSPEED(pp->pio_usb_rx, pp->sm_rx);
  pio_sm_set_enabled(pp->pio_usb_rx, pp->sm_rx, true);

  pio_sm_set_jmp_pin(pp->pio_usb_rx, pp->sm_eop, root->pin_dm);
  pio_sm_set_in_pins(pp->pio_usb_rx, pp->sm_eop, root->pin_dp);
  pio_sm_set_enabled(pp->pio_usb_rx, pp->sm_eop, false);
  SM_SET_CLKDIV(pp->pio_usb_rx, pp->sm_eop, pp->clk_div_fs_rx);

  // Released at our own EOP (see pio_usb_bus_usb_transfer_park_arm_rx), the
  // edge detector would otherwise sample our last data bit through the GPIO
  // synchronizers and take it for the host's reply starting, misaligning the
  // handshake. Same as the host's set_rx_arm_delay().
  const pio_program_t *eop = pp->debug_pin_eop < 0
                                 ? &usb_edge_detector_program
                                 : &usb_edge_detector_debug_program;
  eop_park_instr = eop->instructions[0];
  if (pp->pio_usb_tx == pp->pio_usb_rx) {
    eop_park_instr |= pio_encode_delay(RX_ARM_DELAY);
    pp->pio_usb_rx->instr_mem[pp->offset_eop] = eop_park_instr;
  }
  // irq wait IRQ_RX_EOP becomes irq IRQ_RX_EOP: the flag still marks the EOP,
  // and the detector goes on to wait for the next packet's first edge. No
  // delay, which is there for our own EOP.
  eop_pass_instr = (uint16_t)((eop->instructions[0] & ~pio_encode_irq_wait(false, 0)) |
                              pio_encode_irq_set(false, 0));
  eop_passing = false;

  uint8_t raw_packet[] = {USB_SYNC, USB_PID_ACK};
  pio_usb_ll_encode_tx_data(raw_packet, 2, ack_encoded);
  raw_packet[1] = USB_PID_NAK;
  pio_usb_ll_encode_tx_data(raw_packet, 2, nak_encoded);
  raw_packet[1] = USB_PID_STALL;
  pio_usb_ll_encode_tx_data(raw_packet, 2, stall_encoded);

  pio_usb_mdev_slot_enable(0, 0);

  pio_usb_bus_prepare_receive(pp);
  pio_sm_set_enabled(pp->pio_usb_rx, pp->sm_eop, true);
  pp->pio_usb_rx->irq = IRQ_RX_ALL_MASK;

  // An interrupt when a packet starts, on this core
  pio_set_irqn_source_enabled(pp->pio_usb_rx, 0, pis_interrupt0 + IRQ_RX_START,
                              true);
  pp->device_rx_irq_num = PIO_IRQ_NUM(pp->pio_usb_rx, 0);
  irq_set_exclusive_handler(pp->device_rx_irq_num, mdev_packet_handler);
  irq_set_priority(pp->device_rx_irq_num, PICO_HIGHEST_IRQ_PRIORITY);
  irq_set_enabled(pp->device_rx_irq_num, true);

  initialized = true;
  return true;
}

void pio_usb_mdev_deinit(void) {
  if (!initialized) {
    return;
  }
  initialized = false;
  pio_port_t *pp = PIO_USB_PIO_PORT(0);
  irq_set_enabled(pp->device_rx_irq_num, false);
  irq_remove_handler(pp->device_rx_irq_num, mdev_packet_handler);
  pio_set_irqn_source_enabled(pp->pio_usb_rx, 0, pis_interrupt0 + IRQ_RX_START,
                              false);
  for (uint8_t s = 0; s < PIO_USB_MDEV_SLOT_CNT; s++) {
    pio_usb_mdev_slot_disable(s);
  }
  pio_sm_set_enabled(pp->pio_usb_rx, pp->sm_rx, false);
  pio_sm_set_enabled(pp->pio_usb_rx, pp->sm_eop, false);
  pio_sm_set_enabled(pp->pio_usb_tx, pp->sm_tx, false);
  pio_usb_bus_deinit(pp, PIO_USB_ROOT_PORT(0));
}

#pragma GCC pop_options
