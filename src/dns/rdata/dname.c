#include "common.h"

dns_error_t
dns_rdata_dname_from_wire (dns_cursor_t *p, dns_rdata_dname_t *out)
{
    return rdata_name_from_wire (p, &out->target);
}

dns_error_t
dns_rdata_dname_to_wire (dns_cursor_t *p, const dns_rdata_dname_t *rd, bool compress)
{
    (void)compress;
    return rdata_name_to_wire (p, &rd->target, false);
}

GString *
dns_rdata_dname_debug (const dns_rdata_dname_t *self, GString *gs)
{
    return dns_name_debug (&self->target, gs);
}
