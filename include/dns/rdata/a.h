#ifndef DNSD_DNS_RDATA_A_H
#define DNSD_DNS_RDATA_A_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <glib.h>

#include "dns/cursor.h"
#include "dns/error.h"

typedef struct
{
    uint8_t addr[4];
} dns_rdata_a_t; // A (class IN)

// dns_rdata_a_t <--> uint8_t * (wire format)
dns_error_t
dns_rdata_a_from_wire (dns_cursor_t *p, dns_rdata_a_t *out);
dns_error_t
dns_rdata_a_to_wire (dns_cursor_t *p, const dns_rdata_a_t *rdata, bool compress);

// debug
GString *
dns_rdata_a_debug (const dns_rdata_a_t *self, GString *gs);

#endif
