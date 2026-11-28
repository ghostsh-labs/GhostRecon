-- Per-program request headers (e.g. a researcher-identification header such as
-- X-HackerOne-Researcher: <handle>) added by the gated fetch to every live request
-- for that program. One row per header; a key/value table rather than a JSONB column
-- so the database itself enforces a valid, unique-per-program, non-credential name and
-- a single-line value, and a program's headers disappear with the program.
--
-- These headers identify the researcher. They must never carry credentials or change
-- where/how a request is routed: authentication, cookies, session/token/key names,
-- host/routing overrides, hop-by-hop headers and method overrides are refused here and
-- in intake.ValidateHeaders.

CREATE TABLE company_headers (
    company_id bigint NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    name text NOT NULL CHECK (name ~ '^[A-Za-z0-9!#$%&''*+.^_`|~-]{1,100}$'),
    value text NOT NULL CHECK (length(value) BETWEEN 1 AND 1024 AND value !~ '[[:cntrl:]]'),
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT ck_company_header_not_credential CHECK (
        lower(name) NOT IN ('host','content-length','transfer-encoding','connection','keep-alive',
            'upgrade','te','trailer','expect','proxy-connection','forwarded','via','referer','origin')
        AND lower(name) !~ '(auth|cookie|token|session|secret|passw|api-?key|csrf|xsrf|bearer|credential)'
        AND lower(name) !~ '^(x-forwarded-|x-real-ip|x-client-ip|x-original-|x-rewrite-|x-host|x-http-method|x-method-override|x-envoy-|cf-)'
    )
);
CREATE UNIQUE INDEX company_headers_name ON company_headers(company_id, lower(name));
