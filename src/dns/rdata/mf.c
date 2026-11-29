#include "common.h"

dns_error_t
dns_rdata_mf_from_wire (dns_cursor_t *p, dns_rdata_mf_t *out)
{
    return rdata_name_from_wire (p, &out->madname);
}

dns_error_t
dns_rdata_mf_to_wire (dns_cursor_t *p, const dns_rdata_mf_t *rd, bool compress)
{
    return rdata_name_to_wire (p, &rd->madname, compress);
}

GString *
dns_rdata_mf_debug (const dns_rdata_mf_t *self, GString *gs)
{
    return dns_name_debug (&self->madname, gs);
}
