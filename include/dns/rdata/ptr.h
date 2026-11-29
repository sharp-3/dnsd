#ifndef DNSD_DNS_RDATA_PTR_H
#define DNSD_DNS_RDATA_PTR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <glib.h>

#include "dns/cursor.h"
#include "dns/error.h"
#include "dns/name.h"

typedef struct
{
    dns_name_ref_t ptrdname;
} dns_rdata_ptr_t;

// dns_rdata_ptr_t <--> uint8_t * (wire format)
dns_error_t
dns_rdata_ptr_from_wire (dns_cursor_t *p, dns_rdata_ptr_t *out);
dns_error_t
dns_rdata_ptr_to_wire (dns_cursor_t *p, const dns_rdata_ptr_t *rdata, bool compress);

// debug
GString *
dns_rdata_ptr_debug (const dns_rdata_ptr_t *self, GString *gs);

#endif
