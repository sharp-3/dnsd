#ifndef DNSD_DNS_RDATA_AAAA_H
#define DNSD_DNS_RDATA_AAAA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <glib.h>

#include "dns/cursor.h"
#include "dns/error.h"

typedef struct
{
    uint8_t addr[16];
} dns_rdata_aaaa_t; // AAAA (class IN, RFC 3596)

// dns_rdata_aaaa_t <--> uint8_t * (wire format)
dns_error_t
dns_rdata_aaaa_from_wire (dns_cursor_t *p, dns_rdata_aaaa_t *out);
dns_error_t
dns_rdata_aaaa_to_wire (dns_cursor_t *p, const dns_rdata_aaaa_t *rdata, bool compress);

// debug
GString *
dns_rdata_aaaa_debug (const dns_rdata_aaaa_t *self, GString *gs);

#endif
