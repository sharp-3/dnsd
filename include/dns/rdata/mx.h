#ifndef DNSD_DNS_RDATA_MX_H
#define DNSD_DNS_RDATA_MX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <glib.h>

#include "dns/cursor.h"
#include "dns/error.h"
#include "dns/name.h"

typedef struct
{
    uint16_t       preference;
    dns_name_ref_t exchange;
} dns_rdata_mx_t;

// dns_rdata_mx_t <--> uint8_t * (wire format)
dns_error_t
dns_rdata_mx_from_wire (dns_cursor_t *p, dns_rdata_mx_t *out);
dns_error_t
dns_rdata_mx_to_wire (dns_cursor_t *p, const dns_rdata_mx_t *rdata, bool compress);

// debug
GString *
dns_rdata_mx_debug (const dns_rdata_mx_t *self, GString *gs);

#endif
