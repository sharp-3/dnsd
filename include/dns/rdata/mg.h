#ifndef DNSD_DNS_RDATA_MG_H
#define DNSD_DNS_RDATA_MG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <glib.h>

#include "dns/cursor.h"
#include "dns/error.h"
#include "dns/name.h"

typedef struct
{
    dns_name_ref_t mgmname;
} dns_rdata_mg_t; // MG: mail group member (experimental)

// dns_rdata_mg_t <--> uint8_t * (wire format)
dns_error_t
dns_rdata_mg_from_wire (dns_cursor_t *p, dns_rdata_mg_t *out);
dns_error_t
dns_rdata_mg_to_wire (dns_cursor_t *p, const dns_rdata_mg_t *rdata, bool compress);

// debug
GString *
dns_rdata_mg_debug (const dns_rdata_mg_t *self, GString *gs);

#endif
