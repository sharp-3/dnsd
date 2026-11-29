#ifndef DNSD_DNS_RDATA_MINFO_H
#define DNSD_DNS_RDATA_MINFO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <glib.h>

#include "dns/cursor.h"
#include "dns/error.h"
#include "dns/name.h"

typedef struct
{
    dns_name_ref_t rmailbx; // mailbox responsible for the mailing list or mailbox
    dns_name_ref_t emailbx; // mailbox to receive error messages
} dns_rdata_minfo_t;        // MINFO: mailbox or mail list information

// dns_rdata_minfo_t <--> uint8_t * (wire format)
dns_error_t
dns_rdata_minfo_from_wire (dns_cursor_t *p, dns_rdata_minfo_t *out);
dns_error_t
dns_rdata_minfo_to_wire (dns_cursor_t *p, const dns_rdata_minfo_t *rdata, bool compress);

// debug
GString *
dns_rdata_minfo_debug (const dns_rdata_minfo_t *self, GString *gs);

#endif
