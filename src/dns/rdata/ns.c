#include "common.h"

dns_error_t
dns_rdata_ns_from_wire (dns_cursor_t *p, dns_rdata_ns_t *out)
{
    return rdata_name_from_wire (p, &out->nsdname);
}

dns_error_t
dns_rdata_ns_to_wire (dns_cursor_t *p, const dns_rdata_ns_t *rd, bool compress)
{
    return rdata_name_to_wire (p, &rd->nsdname, compress);
}

GString *
dns_rdata_ns_debug (const dns_rdata_ns_t *self, GString *gs)
{
    return dns_name_debug (&self->nsdname, gs);
}
