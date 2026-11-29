#ifndef DNSD_DNS_RDATA_SOA_H
#define DNSD_DNS_RDATA_SOA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <glib.h>

#include "dns/cursor.h"
#include "dns/error.h"
#include "dns/name.h"

typedef struct
{
    dns_name_ref_t mname;
    dns_name_ref_t rname;
    uint32_t       serial;
    uint32_t       refresh;
    uint32_t       retry;
    uint32_t       expire;
    uint32_t       minimum;
} dns_rdata_soa_t;

// dns_rdata_soa_t <--> uint8_t * (wire format)
dns_error_t
dns_rdata_soa_from_wire (dns_cursor_t *p, dns_rdata_soa_t *out);
dns_error_t
dns_rdata_soa_to_wire (dns_cursor_t *p, const dns_rdata_soa_t *rdata, bool compress);

// debug
GString *
dns_rdata_soa_debug (const dns_rdata_soa_t *self, GString *gs);

#endif
