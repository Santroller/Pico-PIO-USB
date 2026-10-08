
#pragma once

#include "pio_usb_configuration.h"
#include "usb_definitions.h"

#ifdef __cplusplus
 extern "C" {
#endif

// Host functions
usb_device_t *pio_usb_host_init(const pio_usb_configuration_t *c);
int pio_usb_host_add_port(uint8_t pin_dp, PIO_USB_PINOUT pinout);
void pio_usb_host_task(void);
void pio_usb_host_stop(void);
void pio_usb_host_restart(void);
void pio_usb_host_deinit(void);
uint32_t pio_usb_host_get_frame_number(void);

// SOF-only mode lets another core keep the bus alive while this one can't run frames (eg during a
// flash write). While enabled, pio_usb_host_frame() does nothing and the other core calls
// pio_usb_host_sof_only_frame() every 1ms instead, which only sends SOF / keepalive and runs from RAM.
void pio_usb_host_set_sof_only(bool enable);
void pio_usb_host_sof_only_frame(void);
uint32_t pio_usb_host_last_frame_us(void);

// Call this every 1ms when skip_alarm_pool is true.
void pio_usb_host_frame(void);

// Device functions
usb_device_t *pio_usb_device_init(const pio_usb_configuration_t *c,
                                  const usb_descriptor_buffers_t *buffers);
void pio_usb_device_task(void);

// Common functions
endpoint_t *pio_usb_get_endpoint(usb_device_t *device, uint8_t idx);
int pio_usb_get_in_data(endpoint_t *ep, uint8_t *buffer, uint8_t len);
int pio_usb_set_out_data(endpoint_t *ep, const uint8_t *buffer, uint8_t len);

#ifdef __cplusplus
 }
#endif
