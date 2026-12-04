/**
 * Several USB devices on one PIO port.
 *
 * Device mode answering on more than one address: each slot is a device with
 * its own address and endpoints, so an application can put an emulated hub in
 * slot 0 and the devices behind its ports in the others. Only the packet level
 * lives here. Standard requests, the hub and the devices themselves are up to
 * the application, which gets setup packets and completed transfers as events.
 *
 * The packet handler runs from the PIO interrupt on whichever core called
 * pio_usb_mdev_init(), and that core should also call pio_usb_mdev_poll()
 * often (it spots bus resets). Everything else can be called from the other
 * core. It shares Pico-PIO-USB's port and endpoint pool with host mode, so the
 * two can't run at once.
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "pio_usb_configuration.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PIO_USB_MDEV_SLOT_CNT 5
// A slot that isn't answering on any address
#define PIO_USB_MDEV_ADDR_NONE 0xff

typedef enum {
  PIO_USB_MDEV_EVENT_BUS_RESET = 1,
  PIO_USB_MDEV_EVENT_SETUP,
  PIO_USB_MDEV_EVENT_XFER_COMPLETE,
} pio_usb_mdev_event_type_t;

typedef struct {
  uint8_t type;    // pio_usb_mdev_event_type_t
  uint8_t slot;
  uint8_t ep_addr; // XFER_COMPLETE: the endpoint, with 0x80 for IN
  uint16_t len;    // XFER_COMPLETE: bytes transferred
  uint8_t setup[8];
} pio_usb_mdev_event_t;

// Sets the port up and puts slot 0 on address 0. The PIO interrupt is enabled
// on the calling core.
bool pio_usb_mdev_init(const pio_usb_configuration_t *c);
void pio_usb_mdev_deinit(void);
bool pio_usb_mdev_initialized(void);

// Call often from the core that called init. Spots the host resetting the bus,
// which puts every slot but 0 off the bus and slot 0 back on address 0.
void pio_usb_mdev_poll(void);

// Takes the next event, false if there isn't one
bool pio_usb_mdev_pop_event(pio_usb_mdev_event_t *event);
// Events lost because the queue was full
uint32_t pio_usb_mdev_dropped_events(void);
// Frames (SOFs) seen since init
uint32_t pio_usb_mdev_frame_count(void);

// Puts a slot on the bus at addr (0 for a device that was just reset), with
// fresh control endpoints. Its other endpoints are closed.
void pio_usb_mdev_slot_enable(uint8_t slot, uint8_t addr);
// Takes a slot off the bus and closes its endpoints
void pio_usb_mdev_slot_disable(uint8_t slot);
uint8_t pio_usb_mdev_slot_address(uint8_t slot);
// Moves the slot to addr once its next control IN completes, which is the
// status stage of the SET_ADDRESS that asked for it
void pio_usb_mdev_set_address(uint8_t slot, uint8_t addr);

bool pio_usb_mdev_endpoint_open(uint8_t slot, uint8_t const *desc_endpoint);
// Closes everything but the control endpoints
void pio_usb_mdev_endpoint_close_all(uint8_t slot);

bool pio_usb_mdev_transfer(uint8_t slot, uint8_t ep_addr, uint8_t *buffer,
                           uint16_t len);
bool pio_usb_mdev_busy(uint8_t slot, uint8_t ep_addr);
void pio_usb_mdev_stall(uint8_t slot, uint8_t ep_addr);
void pio_usb_mdev_clear_stall(uint8_t slot, uint8_t ep_addr);
bool pio_usb_mdev_stalled(uint8_t slot, uint8_t ep_addr);

#ifdef __cplusplus
}
#endif
