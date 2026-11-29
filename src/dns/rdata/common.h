#ifndef DNSD_DNS_RDATA_COMMON_H
#define DNSD_DNS_RDATA_COMMON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <glib.h>

#include "dns/cursor.h"
#include "dns/error.h"
#include "dns/name.h"
#include "dns/rdata.h"
#include "packet/cursor.h"

// end of reading / writing RDATA
dns_error_t
rdata_end (dns_cursor_t *p, const cursor_t *start, dns_error_t err, dns_error_t overflow_err);
size_t
rdata_remaining (const dns_cursor_t *p);

// RDATA made of a single name (NS, CNAME, PTR, DNAME)
dns_error_t
rdata_name_from_wire (dns_cursor_t *p, dns_name_ref_t *out);
dns_error_t
rdata_name_to_wire (dns_cursor_t *p, const dns_name_ref_t *name, bool compress);

#endif
