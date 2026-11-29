#include "dns/params/opcode.h"
#include "common.h"

static const params_name_t names[] = {
    {DNS_OPCODE_QUERY, "QUERY"},
    {DNS_OPCODE_IQUERY, "IQUERY"},
    {DNS_OPCODE_STATUS, "STATUS"},
    {DNS_OPCODE_NOTIFY, "NOTIFY"},
    {DNS_OPCODE_UPDATE, "UPDATE"},
    {DNS_OPCODE_DSO, "DSO"},
};

static const params_table_t table = PARAMS_TABLE (names, "OPCODE", DNS_OPCODE_MAX);

dns_error_t
dns_opcode_from_string (dns_opcode_t *self, const char *str)
{
    uint32_t    value;
    dns_error_t err = params_from_string (&value, str, &table);
    if (DNS_OK != err) return err;
    *self = (dns_opcode_t)value;
    return DNS_OK;
}

dns_error_t
dns_opcode_to_string (dns_opcode_t self, GString *gs)
{
    params_to_string (&table, self, gs);
    return DNS_OK;
}
