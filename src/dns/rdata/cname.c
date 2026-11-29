#include "common.h"

dns_error_t
dns_rdata_cname_from_wire (dns_cursor_t *p, dns_rdata_cname_t *out)
{
    return rdata_name_from_wire (p, &out->cname);
}

dns_error_t
dns_rdata_cname_to_wire (dns_cursor_t *p, const dns_rdata_cname_t *rd, bool compress)
{
    return rdata_name_to_wire (p, &rd->cname, compress);
}

GString *
dns_rdata_cname_debug (const dns_rdata_cname_t *self, GString *gs)
{
    return dns_name_debug (&self->cname, gs);
}
