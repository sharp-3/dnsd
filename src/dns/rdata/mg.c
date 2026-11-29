#include "common.h"

dns_error_t
dns_rdata_mg_from_wire (dns_cursor_t *p, dns_rdata_mg_t *out)
{
    return rdata_name_from_wire (p, &out->mgmname);
}

dns_error_t
dns_rdata_mg_to_wire (dns_cursor_t *p, const dns_rdata_mg_t *rd, bool compress)
{
    return rdata_name_to_wire (p, &rd->mgmname, compress);
}

GString *
dns_rdata_mg_debug (const dns_rdata_mg_t *self, GString *gs)
{
    return dns_name_debug (&self->mgmname, gs);
}
