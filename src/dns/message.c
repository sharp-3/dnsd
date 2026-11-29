#include <assert.h>
#include <stdlib.h>

#include "dns/message.h"

dns_error_t
dns_message_header_from_wire (dns_cursor_t *p, dns_message_t *out)
{
    dns_header_t hdr;
    dns_error_t  err = dns_header_from_wire (p, &hdr);
    if (DNS_OK != err) return err;

    *out = (dns_message_t){.header = hdr};
    return DNS_OK;
}

static dns_error_t
read_questions (dns_cursor_t *p, unsigned count, dns_question_t **out, dns_error_t *soft)
{
    dns_question_t *qs = NULL;
    if (0 < count && (qs = calloc (count, sizeof *qs)) == NULL) return DNS_ERR_NOMEM;

    for (unsigned i = 0; i < count; i++)
    {
        dns_error_t err = dns_question_from_wire (p, &qs[i]);
        if (!dns_is_ok (err))
        {
            free (qs);
            return err;
        }
        *soft = dns_merge_soft (*soft, err);
    }
    *out = qs;
    return DNS_OK;
}

static dns_error_t
read_records (dns_cursor_t *p, unsigned count, dns_record_t **out, dns_error_t *soft)
{
    dns_record_t *rrs = NULL;
    if (0 < count && (rrs = calloc (count, sizeof *rrs)) == NULL) return DNS_ERR_NOMEM;

    for (unsigned i = 0; i < count; i++)
    {
        dns_error_t err = dns_record_from_wire (p, &rrs[i]);
        if (!dns_is_ok (err))
        {
            free (rrs);
            return err;
        }
        *soft = dns_merge_soft (*soft, err);
    }
    *out = rrs;
    return DNS_OK;
}

dns_error_t
dns_message_body_from_wire (dns_cursor_t *p, dns_message_t *msg)
{
    const dns_header_t *h     = &msg->header;
    cursor_t            start = p->cur;
    dns_error_t         soft  = DNS_OK;
    dns_question_t     *qd    = NULL;
    dns_record_t       *an = NULL, *ns = NULL, *ar = NULL;

    dns_error_t err = read_questions (p, h->qdcount, &qd, &soft);
    if (DNS_OK == err) err = read_records (p, h->ancount, &an, &soft);
    if (DNS_OK == err) err = read_records (p, h->nscount, &ns, &soft);
    if (DNS_OK == err) err = read_records (p, h->arcount, &ar, &soft);
    if (DNS_OK != err)
    {
        free (qd);
        free (an);
        free (ns);
        free (ar);
        return dns_cursor_rewind_return_error (start, p, err);
    }

    msg->question   = qd;
    msg->answer     = an;
    msg->authority  = ns;
    msg->additional = ar;
    return soft;
}

dns_error_t
dns_message_header_to_wire (dns_cursor_t *p, const dns_message_t *self, bool compress)
{
    return dns_header_to_wire (p, &self->header, compress);
}

dns_error_t
dns_message_body_to_wire (dns_cursor_t *p, const dns_message_t *self, bool compress)
{
    const dns_header_t *h     = &self->header;
    cursor_t            start = p->cur;
    dns_error_t         soft  = DNS_OK;

    assert (NULL != self->question || 0 == h->qdcount);
    for (unsigned i = 0; i < h->qdcount; i++)
    {
        dns_error_t err = dns_question_to_wire (p, &self->question[i], compress);
        if (!dns_is_ok (err)) return dns_cursor_rewind_return_error (start, p, err);
        soft = dns_merge_soft (soft, err);
    }

    const struct
    {
        unsigned            count;
        const dns_record_t *records;
    } sections[] = {
        {h->ancount, self->answer},
        {h->nscount, self->authority},
        {h->arcount, self->additional},
    };
    for (size_t s = 0; s < sizeof sections / sizeof sections[0]; s++)
    {
        assert (NULL != sections[s].records || 0 == sections[s].count);
        for (unsigned i = 0; i < sections[s].count; i++)
        {
            dns_error_t err = dns_record_to_wire (p, &sections[s].records[i], compress);
            if (!dns_is_ok (err)) return dns_cursor_rewind_return_error (start, p, err);
            soft = dns_merge_soft (soft, err);
        }
    }
    return soft;
}

void
dns_message_free (dns_message_t *msg)
{
    if (NULL == msg) return;
    free (msg->question);
    free (msg->answer);
    free (msg->authority);
    free (msg->additional);
    msg->question   = NULL;
    msg->answer     = NULL;
    msg->authority  = NULL;
    msg->additional = NULL;
}

GString *
dns_message_debug (const dns_message_t *self, GString *gs)
{
    const dns_header_t *h = &self->header;
    dns_header_debug (h, gs);

    // a section that was not read (NULL) is not shown
    if (NULL != self->question && 0 < h->qdcount)
    {
        g_string_append (gs, "\n;; QUESTION SECTION:");
        for (unsigned i = 0; i < h->qdcount; i++)
        {
            g_string_append_c (gs, '\n');
            dns_question_debug (&self->question[i], gs);
        }
    }

    const struct
    {
        const char         *title;
        unsigned            count;
        const dns_record_t *records;
    } sections[] = {
        {"ANSWER", h->ancount, self->answer},
        {"AUTHORITY", h->nscount, self->authority},
        {"ADDITIONAL", h->arcount, self->additional},
    };
    for (size_t s = 0; s < sizeof sections / sizeof sections[0]; s++)
    {
        if (NULL == sections[s].records || 0 == sections[s].count) continue;
        g_string_append_printf (gs, "\n;; %s SECTION:", sections[s].title);
        for (unsigned i = 0; i < sections[s].count; i++)
        {
            g_string_append_c (gs, '\n');
            dns_record_debug (&sections[s].records[i], gs);
        }
    }
    return gs;
}
