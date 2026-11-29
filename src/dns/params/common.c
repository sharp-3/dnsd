#include <string.h>

#include "common.h"

void
params_to_string (const params_table_t *t, uint32_t value, GString *gs)
{
    for (size_t i = 0; i < t->count; i++)
    {
        if (t->names[i].value == value)
        {
            g_string_append (gs, t->names[i].name);
            return;
        }
    }
    g_string_append_printf (gs, "%s%lu", t->prefix, (unsigned long)value);
}

static dns_error_t
generic_from_string (uint32_t *self, const char *str, const params_table_t *t)
{
    size_t prefix_len = strlen (t->prefix);
    if (0 != strncmp (str, t->prefix, prefix_len)) return DNS_ERR_BAD_TEXT;

    guint64 value;
    if (!g_ascii_string_to_unsigned (str + prefix_len, 10, 0, t->max, &value, NULL))
        return DNS_ERR_BAD_TEXT;
    *self = (uint32_t)value;
    return DNS_OK;
}

dns_error_t
params_from_string (uint32_t *self, const char *str, const params_table_t *t)
{
    for (size_t i = 0; i < t->count; i++)
    {
        if (0 == strcmp (str, t->names[i].name))
        {
            *self = t->names[i].value;
            return DNS_OK;
        }
    }
    return generic_from_string (self, str, t);
}
