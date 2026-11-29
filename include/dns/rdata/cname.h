#ifndef DNSD_DNS_RDATA_CNAME_H
#define DNSD_DNS_RDATA_CNAME_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <glib.h>

#include "dns/cursor.h"
#include "dns/error.h"
#include "dns/name.h"

typedef struct
{
    dns_name_ref_t cname;
} dns_rdata_cname_t;

// dns_rdata_cname_t <--> uint8_t * (wire format)
dns_error_t
dns_rdata_cname_from_wire (dns_cursor_t *p, dns_rdata_cname_t *out);
dns_error_t
dns_rdata_cname_to_wire (dns_cursor_t *p, const dns_rdata_cname_t *rdata, bool compress);

// debug
GString *
dns_rdata_cname_debug (const dns_rdata_cname_t *self, GString *gs);

#endif
