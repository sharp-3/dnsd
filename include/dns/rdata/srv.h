#ifndef DNSD_DNS_RDATA_SRV_H
#define DNSD_DNS_RDATA_SRV_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <glib.h>

#include "dns/cursor.h"
#include "dns/error.h"
#include "dns/name.h"

typedef struct
{
    uint16_t       priority;
    uint16_t       weight;
    uint16_t       port;
    dns_name_ref_t target;
} dns_rdata_srv_t; // RFC 2782

// dns_rdata_srv_t <--> uint8_t * (wire format)
dns_error_t
dns_rdata_srv_from_wire (dns_cursor_t *p, dns_rdata_srv_t *out);
dns_error_t
dns_rdata_srv_to_wire (dns_cursor_t *p, const dns_rdata_srv_t *rdata, bool compress);

// debug
GString *
dns_rdata_srv_debug (const dns_rdata_srv_t *self, GString *gs);

#endif
