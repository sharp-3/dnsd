#ifndef DNSD_DNS_RDATA_UNKNOWN_H
#define DNSD_DNS_RDATA_UNKNOWN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <glib.h>

#include "dns/cursor.h"
#include "dns/error.h"

typedef struct
{
    const uint8_t *data;
    size_t         len;
} dns_rdata_unknown_t;

// dns_rdata_unknown_t <--> uint8_t * (wire format)
dns_error_t
dns_rdata_unknown_from_wire (dns_cursor_t *p, dns_rdata_unknown_t *out);
dns_error_t
dns_rdata_unknown_to_wire (dns_cursor_t *p, const dns_rdata_unknown_t *rdata, bool compress);

// debug
GString *
dns_rdata_unknown_debug (const dns_rdata_unknown_t *self, GString *gs);

#endif
