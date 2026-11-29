#include "common.h"

dns_error_t
dns_rdata_ptr_from_wire (dns_cursor_t *p, dns_rdata_ptr_t *out)
{
    return rdata_name_from_wire (p, &out->ptrdname);
}

dns_error_t
dns_rdata_ptr_to_wire (dns_cursor_t *p, const dns_rdata_ptr_t *rd, bool compress)
{
    return rdata_name_to_wire (p, &rd->ptrdname, compress);
}

GString *
dns_rdata_ptr_debug (const dns_rdata_ptr_t *self, GString *gs)
{
    return dns_name_debug (&self->ptrdname, gs);
}
