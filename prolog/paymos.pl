/*  Part of Paymos SWI-Prolog SDK (pack: paymos)
    Author:        Alex Volkov <alex@paymos.io>
    Maintainer:    Paymos Labs <support@paymos.io>
    WWW:           https://paymos.io/docs/server-sdks
    Copyright (c)  2026 Paymos Labs
    License:       MIT
*/

:- module(paymos, [
    paymos_canonical_query/2,
    paymos_validate_path/1,
    paymos_sign_request/3,
    paymos_sign_request_details/3,
    paymos_verify_webhook/4,
    paymos_sign_webhook/4,
    paymos_is_safe_checkout_url/1,
    paymos_redact_secrets/3,
    paymos_parse_problem_details/3
]).
:- reexport(paymos_catalog).

:- use_module(library(crypto), [crypto_data_hash/3, hex_bytes/2]).
:- use_module(library(base64), [base64_encoded/3]).
:- use_module(library(uri), [uri_components/2]).
:- use_module(library(utf8), [utf8_codes/3]).
:- use_module(library(lists), [append/3, member/2, reverse/2]).

:- if(exists_source(library(json))).
:- use_module(library(json), [json_read_dict/3]).
:- else.
:- use_module(library(http/json), [json_read_dict/3]).
:- endif.

/** <module> Official Paymos SWI-Prolog SDK

Pure SWI-Prolog implementation of the Paymos Merchant API v1 canonical
HMAC-SHA256 request signer, fail-closed constant-time offline webhook
verifier, Hosted Checkout URL validator, linear-time secret redactor,
strict RFC 9457 `ProblemDetails` parser, and canonical Paymos product catalog.

Zero external packs, zero C FFI, and zero network calls during signing,
verification, or testing. All Merchant API Sandbox (`pk_test_*` / `rk_test_*`)
and Production (`pk_live_*` / `rk_live_*`) requests share the single canonical
host `https://api.paymos.io`.

@author Alex Volkov <alex@paymos.io>
@license MIT
@see https://paymos.io/docs/server-sdks
@see https://paymos.io/docs/webhooks/verify
*/

% ============================================================================
% Safety constants
% ============================================================================

max_url_length(2048).
max_path_decode_passes(6).
max_webhook_header_bytes(4096).
max_webhook_payload_bytes(1048576).
max_webhook_signatures(16).
default_webhook_tolerance_seconds(300).
min_webhook_tolerance_seconds(0).
max_webhook_tolerance_seconds(86400).
max_unix_timestamp(999999999999).
min_explicit_secret_length(6).
max_problem_body_bytes(65536).
max_problem_string_len(512).
max_problem_code_len(128).
max_problem_errors(50).
redacted_placeholder("[REDACTED]").

% ============================================================================
% Public Predicate: paymos_canonical_query/2
% ============================================================================

%!  paymos_canonical_query(+Params, -CanonicalQuery:string) is semidet.
%
%   Builds a canonical Paymos query string using RFC 3986 encode-before-sort
%   semantics:
%     1. RFC 3986 percent-encodes every `(Key, Value)` pair BEFORE sorting
%        (UTF-8 bytes; only `A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~` remain
%        unencoded; hex digits are uppercase).
%     2. Sorts encoded pairs lexicographically by ASCII code point (first by
%        encoded key, then by encoded value) while preserving repeated pairs.
%     3. Prepends `"?"` when non-empty, or unifies CanonicalQuery with `""`
%        when empty.
%
%   Params may be:
%     * a list of `Key=Value` or `Key-Value` pairs (where `Value` is a scalar
%       atom/string/finite number or a non-empty list of scalars), or
%     * a SWI-Prolog dict (skipping `null` values).
%
%   Fails closed on empty keys, empty string values, empty value lists,
%   control characters, or non-finite/invalid values.

paymos_canonical_query(Params, CanonicalQuery) :-
    nonvar(Params),
    collect_query_pairs(Params, EncodedPairs),
    (   EncodedPairs == []
    ->  CanonicalQuery = ""
    ;   msort(EncodedPairs, SortedPairs),
        format_query_pairs(SortedPairs, Parts),
        atomics_to_string(Parts, "&", Joined),
        string_concat("?", Joined, CanonicalQuery)
    ),
    !.

collect_query_pairs([], []) :- !.
collect_query_pairs(Dict, Pairs) :-
    is_dict(Dict),
    !,
    dict_pairs(Dict, _, RawPairs),
    expand_dict_query_pairs(RawPairs, Pairs).
collect_query_pairs(List, Pairs) :-
    is_list(List),
    expand_list_query_pairs(List, Pairs).

expand_dict_query_pairs([], []).
expand_dict_query_pairs([Key-Val|Rest], Out) :-
    (   Val == null
    ->  validate_query_key(Key, _),
        expand_dict_query_pairs(Rest, Out)
    ;   encode_query_entry(Key, Val, EntryPairs),
        append(EntryPairs, TailOut, Out),
        expand_dict_query_pairs(Rest, TailOut)
    ).

expand_list_query_pairs([], []).
expand_list_query_pairs([Item|Rest], Out) :-
    nonvar(Item),
    extract_kv_item(Item, Key, Val),
    encode_query_entry(Key, Val, EntryPairs),
    append(EntryPairs, TailOut, Out),
    expand_list_query_pairs(Rest, TailOut).

extract_kv_item(Key=Val, Key, Val) :- !.
extract_kv_item(Key-Val, Key, Val).

encode_query_entry(Key, Val, Pairs) :-
    validate_query_key(Key, EncKey),
    nonvar(Val),
    (   is_list(Val)
    ->  Val \== [],
        encode_query_scalar_list(Val, EncKey, Pairs)
    ;   normalize_query_scalar(Val, EncVal),
        Pairs = [EncKey-EncVal]
    ).

encode_query_scalar_list([], _, []).
encode_query_scalar_list([V|Vs], EncKey, [EncKey-EncVal|Rest]) :-
    normalize_query_scalar(V, EncVal),
    encode_query_scalar_list(Vs, EncKey, Rest).

validate_query_key(Key, EncKey) :-
    to_string_strict(Key, KeyStr),
    KeyStr \== "",
    \+ has_control_char(KeyStr),
    rfc3986_encode_string(KeyStr, EncKey).

normalize_query_scalar(Val, EncVal) :-
    nonvar(Val),
    (   (string(Val) ; atom(Val))
    ->  Val \== null,
        to_string_strict(Val, Str),
        Str \== "",
        \+ has_control_char(Str)
    ;   integer(Val)
    ->  number_string(Val, Str)
    ;   float(Val)
    ->  is_finite_float(Val),
        number_string(Val, Str)
    ),
    rfc3986_encode_string(Str, EncVal).

is_finite_float(F) :-
    float(F),
    float_class(F, Class),
    Class \== nan,
    Class \== infinite.

format_query_pairs([], []).
format_query_pairs([K-V|Rest], [Part|Parts]) :-
    atomics_to_string([K, "=", V], Part),
    format_query_pairs(Rest, Parts).

% ============================================================================
% Public Predicate: paymos_validate_path/1
% ============================================================================

%!  paymos_validate_path(+Path) is semidet.
%
%   Strictly validates an API request path (e.g. `"/v1/time"`, `"/v1/invoices"`).
%   Must start with `'/'`, be at most 2048 printable ASCII characters without
%   whitespace, and must not contain internal `'//'`, `'.'` or `'..'`
%   dot-segments, `'\\'`, `'?'`, `'#'`, control characters, malformed percent
%   escapes, or single/multi-pass `%2e`, `%2f`, `%25`, `%5c` traversal.

paymos_validate_path(Path) :-
    to_string_strict(Path, PathStr),
    string_codes(PathStr, Codes),
    max_url_length(MaxLen),
    length(Codes, Len),
    Len >= 1,
    Len =< MaxLen,
    Codes = [0'/|_],
    validate_path_codes_strict(Codes),
    max_path_decode_passes(MaxPasses),
    validate_path_decode_passes(Codes, MaxPasses),
    !.

validate_path_codes_strict(Codes) :-
    all_printable_nonws_ascii(Codes),
    \+ member(0'?, Codes),
    \+ member(0'#, Codes),
    \+ member(0'\\, Codes),
    \+ has_dot_or_slash_anomaly(Codes),
    \+ has_malformed_percent(Codes),
    \+ has_percent_traversal(Codes).

validate_path_decode_passes(Codes, PassesLeft) :-
    (   PassesLeft =:= 0
    ->  \+ has_percent_traversal(Codes),
        \+ member(0'%, Codes)
    ;   decode_percent_once(Codes, Decoded, Changed),
        (   Changed == false
        ->  true
        ;   validate_path_codes_strict(Decoded),
            NextPasses is PassesLeft - 1,
            validate_path_decode_passes(Decoded, NextPasses)
        )
    ).

all_printable_nonws_ascii([]).
all_printable_nonws_ascii([C|Cs]) :-
    C >= 0x21,
    C =< 0x7E,
    all_printable_nonws_ascii(Cs).

has_dot_or_slash_anomaly(Codes) :-
    has_double_slash(Codes),
    !.
has_dot_or_slash_anomaly(Codes) :-
    split_codes_on(Codes, 0'/, Segments),
    member(Seg, Segments),
    (Seg == [0'.] ; Seg == [0'., 0'.]),
    !.

has_double_slash([0'/, 0'/|_]) :- !.
has_double_slash([_|T]) :-
    has_double_slash(T).

has_malformed_percent([0'%, H1, H2|T]) :-
    !,
    (   is_hex_code(H1), is_hex_code(H2)
    ->  has_malformed_percent(T)
    ;   true
    ).
has_malformed_percent([0'%|_]) :- !.
has_malformed_percent([_|T]) :-
    has_malformed_percent(T).

has_percent_traversal([0'%, H1, H2|T]) :-
    !,
    (   is_traversal_hex_pair(H1, H2)
    ->  true
    ;   has_percent_traversal(T)
    ).
has_percent_traversal([_|T]) :-
    has_percent_traversal(T).

is_traversal_hex_pair(H1, H2) :-
    to_lower_ascii(H1, L1),
    to_lower_ascii(H2, L2),
    (   L1 == 0'2, L2 == 0'5
    ;   L1 == 0'2, L2 == 0'e
    ;   L1 == 0'2, L2 == 0'f
    ;   L1 == 0'5, L2 == 0'c
    ),
    !.

decode_percent_once([], [], false).
decode_percent_once([0'%, H1, H2|T], [Byte|Rest], true) :-
    hex_value(H1, V1),
    hex_value(H2, V2),
    !,
    Byte is (V1 << 4) \/ V2,
    decode_percent_once(T, Rest, _).
decode_percent_once([C|T], [C|Rest], Changed) :-
    decode_percent_once(T, Rest, Changed).

% ============================================================================
% Public Predicates: paymos_sign_request/3 & paymos_sign_request_details/3
% ============================================================================

%!  paymos_sign_request(+Options, +Request, -Headers:list) is semidet.
%
%   Signs a Paymos Merchant API v1 request using canonical HMAC-SHA256.
%
%   Unifies Headers with:
%     `['Authorization'-AuthHeader, 'X-Request-Timestamp'-TimestampStr]`
%   where `AuthHeader` is `"HMAC-SHA256 {api_key}:{base64}"` and
%   `TimestampStr` is `"{unix_seconds}"`.
%
%   Canonical string signed with UTF-8 `api_secret`:
%     `"{ts}\n{UPPER_METHOD}\n{path}\n{canonical_query}\n{body_sha256_or_empty}"`
%   Empty request bodies produce `""` (never `sha256("")`).
%
%   Options may be an option list `[api_key(Key), api_secret(Secret)]` or a
%   dict `_{api_key: Key, api_secret: Secret}`.
%
%   Request may be an option list or dict containing:
%     * `method` (required) — ASCII HTTP method token (uppercased)
%     * `path` (required) — validated via paymos_validate_path/1
%     * `query` (optional, default `""`) — canonicalized params or raw query
%     * `body` (optional, default `""`) — UTF-8 string/atom or byte list
%     * `timestamp` (optional) — positive Unix timestamp (1..12 digits);
%       fails closed on `null`, non-positive, non-integer, or leading zeros
%
%   Rejects control characters and raw secret prefixes in `api_key`, `path`,
%   or `query`.

paymos_sign_request(Options, Request, Headers) :-
    paymos_sign_request_details(Options, Request, Details),
    Headers = Details.headers.

%!  paymos_sign_request_details(+Options, +Request, -Details:dict) is semidet.
%
%   Same as paymos_sign_request/3, returning a structured dict
%   `paymos_signed_request{authorization, timestamp, signature, body_sha256,
%   method, path, query, string_to_sign, headers}`.

paymos_sign_request_details(Options, Request, Details) :-
    nonvar(Options),
    nonvar(Request),
    get_param_required(Options, api_key, RawApiKey),
    get_param_required(Options, api_secret, RawApiSecret),
    validate_api_key(RawApiKey, ApiKeyStr),
    validate_api_secret(RawApiSecret, ApiSecretStr),
    ApiKeyStr \== ApiSecretStr,
    get_param_required(Request, method, RawMethod),
    normalize_http_method(RawMethod, UpperMethod),
    get_param_required(Request, path, RawPath),
    paymos_validate_path(RawPath),
    to_string_strict(RawPath, PathStr),
    \+ contains_raw_secret_prefix_in_path(PathStr),
    \+ embeds_explicit_secret(PathStr, ApiSecretStr),
    resolve_request_query(Request, ApiSecretStr, CanonicalQuery),
    resolve_request_body_hash(Request, BodyHash),
    resolve_request_timestamp(Request, TsStr),
    atomics_to_string(
        [TsStr, "\n", UpperMethod, "\n", PathStr, "\n", CanonicalQuery, "\n", BodyHash],
        StringToSign
    ),
    hmac_sha256_base64(ApiSecretStr, StringToSign, Signature),
    atomics_to_string(["HMAC-SHA256 ", ApiKeyStr, ":", Signature], AuthHeader),
    Headers = ['Authorization'-AuthHeader, 'X-Request-Timestamp'-TsStr],
    Details = paymos_signed_request{
        authorization: AuthHeader,
        timestamp: TsStr,
        signature: Signature,
        body_sha256: BodyHash,
        method: UpperMethod,
        path: PathStr,
        query: CanonicalQuery,
        string_to_sign: StringToSign,
        headers: Headers
    },
    !.

validate_api_key(RawKey, KeyStr) :-
    to_string_strict(RawKey, KeyStr),
    string_codes(KeyStr, Codes),
    length(Codes, Len),
    Len >= 1,
    Len =< 256,
    all_printable_nonws_ascii(Codes),
    \+ member(0':, Codes),
    \+ has_secret_only_prefix_at_start(KeyStr).

validate_api_secret(RawSecret, SecretStr) :-
    to_string_strict(RawSecret, SecretStr),
    SecretStr \== "",
    \+ is_whitespace_only(SecretStr),
    \+ has_control_char(SecretStr).

normalize_http_method(RawMethod, UpperMethod) :-
    to_string_strict(RawMethod, MethodStr),
    string_codes(MethodStr, Codes),
    length(Codes, Len),
    Len >= 1,
    Len =< 16,
    all_ascii_letters(Codes),
    string_upper(MethodStr, UpperMethod).

all_ascii_letters([]).
all_ascii_letters([C|Cs]) :-
    (   (C >= 0'A, C =< 0'Z)
    ;   (C >= 0'a, C =< 0'z)
    ),
    !,
    all_ascii_letters(Cs).

has_secret_only_prefix_at_start(Str) :-
    string_lower(Str, Lower),
    string_codes(Lower, Codes),
    secret_only_prefix(Prefix),
    append(Prefix, _, Codes),
    !.

contains_raw_secret_prefix_in_path(Str) :-
    (   string_has_raw_secret_prefix(Str)
    ;   decode_percent_fully(Str, DecodedStr),
        DecodedStr \== Str,
        string_has_raw_secret_prefix(DecodedStr)
    ),
    !.

string_has_raw_secret_prefix(Str) :-
    string_lower(Str, Lower),
    string_codes(Lower, Codes),
    has_secret_only_prefix_anchored(Codes).

has_secret_only_prefix_anchored(Codes) :-
    has_secret_only_prefix_at(Codes, true).

has_secret_only_prefix_at([], _) :-
    !,
    fail.
has_secret_only_prefix_at(Codes, true) :-
    secret_only_prefix(Prefix),
    append(Prefix, _, Codes),
    !.
has_secret_only_prefix_at([C|Rest], _) :-
    (   is_secret_boundary_code(C)
    ->  NextBoundary = true
    ;   NextBoundary = false
    ),
    has_secret_only_prefix_at(Rest, NextBoundary).

is_secret_boundary_code(C) :-
    (   C == 0'/ ; C == 0'- ; C == 0'_ ; C == 0'= ; C == 0'&
    ;   C == 0'? ; C == 0'  ; C == 0': ; C == 0', ; C == 0';
    ),
    !.

secret_only_prefix(Codes) :-
    member(S, ["sk_live_", "sk_test_", "rs_live_", "rs_test_", "whsec_", "wgt_"]),
    string_codes(S, Codes).

embeds_explicit_secret(Haystack, SecretStr) :-
    min_explicit_secret_length(MinLen),
    string_length(SecretStr, SLen),
    SLen >= MinLen,
    (   sub_string(Haystack, _, _, _, SecretStr)
    ;   rfc3986_encode_string(SecretStr, EncSecretStr),
        sub_string(Haystack, _, _, _, EncSecretStr)
    ;   decode_percent_fully(Haystack, DecodedHaystack),
        DecodedHaystack \== Haystack,
        sub_string(DecodedHaystack, _, _, _, SecretStr)
    ),
    !.

decode_percent_fully(Str, DecodedStr) :-
    string_codes(Str, Codes),
    max_path_decode_passes(MaxPasses),
    decode_percent_loop(Codes, MaxPasses, FinalBytes),
    (   catch(phrase(utf8_codes(Utf8Codes), FinalBytes), _, fail)
    ->  string_codes(DecodedStr, Utf8Codes)
    ;   string_codes(DecodedStr, FinalBytes)
    ).

decode_percent_loop(Codes, 0, Codes) :- !.
decode_percent_loop(Codes, PassesLeft, FinalCodes) :-
    decode_percent_once(Codes, Decoded, Changed),
    (   Changed == false
    ->  FinalCodes = Codes
    ;   NextPasses is PassesLeft - 1,
        decode_percent_loop(Decoded, NextPasses, FinalCodes)
    ).

resolve_request_query(Request, ApiSecretStr, CanonicalQuery) :-
    (   get_param_optional(Request, query, RawQuery)
    ->  normalize_query_for_signing(RawQuery, CanonicalQuery)
    ;   CanonicalQuery = ""
    ),
    \+ contains_raw_secret_prefix_in_path(CanonicalQuery),
    \+ embeds_explicit_secret(CanonicalQuery, ApiSecretStr).

normalize_query_for_signing(RawQuery, "") :-
    (RawQuery == "" ; RawQuery == '' ; RawQuery == "?" ; RawQuery == '?' ; RawQuery == []),
    !.
normalize_query_for_signing(RawQuery, CanonicalQuery) :-
    (string(RawQuery) ; atom(RawQuery)),
    !,
    RawQuery \== null,
    to_string_strict(RawQuery, QStr),
    string_codes(QStr, Codes),
    max_url_length(MaxLen),
    length(Codes, Len),
    Len >= 1,
    Len =< MaxLen,
    all_printable_nonws_ascii(Codes),
    \+ member(0'#, Codes),
    \+ member(0'\\, Codes),
    (   Codes = [0'?|_]
    ->  CanonicalQuery = QStr
    ;   string_concat("?", QStr, CanonicalQuery)
    ).
normalize_query_for_signing(RawQuery, CanonicalQuery) :-
    paymos_canonical_query(RawQuery, CanonicalQuery).

resolve_request_body_hash(Request, BodyHash) :-
    (   get_param_optional(Request, body, RawBody)
    ->  compute_body_hash(RawBody, BodyHash)
    ;   BodyHash = ""
    ).

compute_body_hash(RawBody, "") :-
    (RawBody == "" ; RawBody == '' ; RawBody == []),
    !.
compute_body_hash(RawBody, BodyHash) :-
    nonvar(RawBody),
    (   (string(RawBody) ; atom(RawBody))
    ->  RawBody \== null,
        text_to_utf8_bytes(RawBody, Bytes)
    ;   is_list(RawBody),
        all_byte_values(RawBody),
        Bytes = RawBody
    ),
    Bytes \== [],
    crypto_data_hash(Bytes, HashAtom, [algorithm(sha256), encoding(octet)]),
    atom_string(HashAtom, BodyHash).

resolve_request_timestamp(Request, TsStr) :-
    (   get_param_optional(Request, timestamp, RawTs)
    ->  normalize_positive_timestamp_string(RawTs, TsStr)
    ;   get_time(NowF),
        Now is floor(NowF),
        normalize_positive_timestamp_string(Now, TsStr)
    ).

normalize_positive_timestamp_string(RawTs, TsStr) :-
    nonvar(RawTs),
    max_unix_timestamp(MaxTs),
    (   integer(RawTs)
    ->  RawTs > 0,
        RawTs =< MaxTs,
        number_string(RawTs, TsStr)
    ;   (string(RawTs) ; atom(RawTs))
    ->  RawTs \== null,
        to_string_strict(RawTs, TsStr),
        is_valid_unix_timestamp_str(TsStr)
    ).

is_valid_unix_timestamp_str(Str) :-
    string_codes(Str, Codes),
    Codes = [First|Rest],
    First >= 0'1,
    First =< 0'9,
    length(Rest, RestLen),
    RestLen =< 11,
    all_ascii_digits(Rest).

all_ascii_digits([]).
all_ascii_digits([C|Cs]) :-
    C >= 0'0,
    C =< 0'9,
    all_ascii_digits(Cs).

% ============================================================================
% Public Predicates: paymos_verify_webhook/4 & paymos_sign_webhook/4
% ============================================================================

%!  paymos_verify_webhook(+Header, +RawBody, +Options, -Result) is det.
%
%   Fail-closed, constant-time offline verifier for Paymos `X-Webhook-Signature`
%   headers (`t={unix},v1={64-lower-hex}[,v1=...]`).
%
%   Evaluates ALL `(Secret, V1)` pairs using bitwise XOR accumulation across
%   all 64 characters of every lowercase hex digest and bitwise OR match
%   accumulation across every pair with ZERO early exit.
%
%   RawBody may be a UTF-8 string, atom, or list of byte integers (`0..255`).
%
%   Options may be an option list or dict containing:
%     * `secret` (required unless `secrets` provided) — active webhook secret
%       (or list of secrets)
%     * `previous_secret` (optional) — previous secret during rotation
%     * `now` (required) — positive integer Unix reference timestamp
%     * `tolerance` (optional, default `300`) — integer replay tolerance in
%       seconds (`0..86400`); fails closed on explicit invalid values
%
%   Unifies Result with:
%     * `ok(paymos_webhook_verified{timestamp, skew_seconds, matched_index,
%       matched_secret_index, signature_count})` on valid signature
%     * `error(Reason, Message)` on any failure (never throws on malformed input)

paymos_verify_webhook(Header, RawBody, Options, Result) :-
    (   verify_webhook_impl(Header, RawBody, Options, Result0)
    ->  Result = Result0
    ;   Result = error(malformed_header, "Webhook verification failed.")
    ),
    !.

verify_webhook_impl(Header, RawBody, Options, Result) :-
    max_webhook_payload_bytes(MaxPayload),
    body_to_bytes_bounded(RawBody, MaxPayload, BodyBytes, BodyStatus),
    (   BodyStatus == invalid_body
    ->  Result = error(invalid_body, "Webhook raw body must be a UTF-8 string, atom, or byte list.")
    ;   BodyStatus == payload_too_large
    ->  Result = error(payload_too_large, "Webhook payload exceeds maximum size of 1048576 bytes.")
    ;   \+ valid_options_container(Options)
    ->  Result = error(invalid_options, "Webhook verification options must be an option list or dict.")
    ;   extract_candidate_secrets(Options, CandidateSecrets, SecretStatus),
        (   SecretStatus \== ok
        ->  Result = error(empty_secret, "Webhook signing secret is required.")
        ;   extract_tolerance(Options, Tolerance, TolStatus),
            (   TolStatus \== ok
            ->  Result = error(invalid_tolerance, "Replay tolerance must be an integer between 0 and 86400 seconds.")
            ;   extract_now_timestamp(Options, Now, NowStatus),
                (   NowStatus \== ok
                ->  Result = error(invalid_timestamp, "Reference Unix timestamp (now) must be a positive integer.")
                ;   (   parse_webhook_header(Header, Ts, V1CodesList)
                    ->  Skew is abs(Now - Ts),
                        (   Skew > Tolerance
                        ->  Result = error(timestamp_skew, "Webhook timestamp skew exceeds allowed replay tolerance.")
                        ;   verify_all_pairs_ct(CandidateSecrets, Ts, BodyBytes, V1CodesList, MatchedFlag, MatchedSecretIdx, MatchedSigIdx),
                            length(V1CodesList, SigCount),
                            (   MatchedFlag =:= 1
                            ->  Result = ok(paymos_webhook_verified{
                                    timestamp: Ts,
                                    skew_seconds: Skew,
                                    matched_index: MatchedSigIdx,
                                    matched_secret_index: MatchedSecretIdx,
                                    signature_count: SigCount
                                })
                            ;   Result = error(signature_mismatch, "Webhook signature did not match payload bytes.")
                            )
                        )
                    ;   Result = error(malformed_header, "Malformed X-Webhook-Signature header.")
                    )
                )
            )
        )
    ).

valid_options_container(Opts) :-
    nonvar(Opts),
    (is_dict(Opts) ; is_list(Opts)).

extract_candidate_secrets(Options, SecretBytesList, Status) :-
    (   extract_candidate_secrets_strict(Options, SecretBytesList),
        SecretBytesList \== []
    ->  Status = ok
    ;   SecretBytesList = [],
        Status = empty_secret
    ).

extract_candidate_secrets_strict(Options, AllSecretBytes) :-
    (   get_param_optional(Options, secret, RawSecret)
    ->  collect_secret_value(RawSecret, PrimarySecrets)
    ;   PrimarySecrets = []
    ),
    (   get_param_optional(Options, secrets, RawSecretsList)
    ->  nonvar(RawSecretsList),
        is_list(RawSecretsList),
        collect_secret_list(RawSecretsList, ExtraSecrets)
    ;   ExtraSecrets = []
    ),
    (   get_param_optional(Options, previous_secret, RawPrev)
    ->  collect_optional_secret_value(RawPrev, PrevSecrets)
    ;   PrevSecrets = []
    ),
    append(PrimarySecrets, ExtraSecrets, S1),
    append(S1, PrevSecrets, AllSecretBytes).

collect_secret_value(Raw, Secrets) :-
    nonvar(Raw),
    (   is_list(Raw)
    ->  collect_secret_list(Raw, Secrets)
    ;   validate_webhook_secret_bytes(Raw, Bytes),
        Secrets = [Bytes]
    ).

collect_optional_secret_value(Raw, []) :-
    (Raw == null ; Raw == none ; Raw == "" ; Raw == ''),
    !.
collect_optional_secret_value(Raw, [Bytes]) :-
    validate_webhook_secret_bytes(Raw, Bytes).

collect_secret_list([], []).
collect_secret_list([S|Ss], [Bytes|Rest]) :-
    validate_webhook_secret_bytes(S, Bytes),
    collect_secret_list(Ss, Rest).

validate_webhook_secret_bytes(Raw, Bytes) :-
    to_string_strict(Raw, Str),
    Str \== "",
    \+ is_whitespace_only(Str),
    \+ has_control_char(Str),
    string_codes(Str, Codes),
    phrase(utf8_codes(Codes), Bytes).

extract_tolerance(Options, Tol, Status) :-
    (   get_param_optional(Options, tolerance, RawTol)
    ->  validate_tolerance_value(RawTol, Tol, Status)
    ;   get_param_optional(Options, tolerance_seconds, RawTol)
    ->  validate_tolerance_value(RawTol, Tol, Status)
    ;   default_webhook_tolerance_seconds(Tol),
        Status = ok
    ).

validate_tolerance_value(RawTol, Tol, Status) :-
    min_webhook_tolerance_seconds(MinT),
    max_webhook_tolerance_seconds(MaxT),
    (   nonvar(RawTol),
        integer(RawTol),
        RawTol >= MinT,
        RawTol =< MaxT
    ->  Tol = RawTol,
        Status = ok
    ;   Tol = 0,
        Status = invalid_tolerance
    ).

extract_now_timestamp(Options, Now, Status) :-
    max_unix_timestamp(MaxTs),
    (   get_param_optional(Options, now, RawNow),
        nonvar(RawNow),
        integer(RawNow),
        RawNow > 0,
        RawNow =< MaxTs
    ->  Now = RawNow,
        Status = ok
    ;   Now = 0,
        Status = invalid_timestamp
    ).

parse_webhook_header(Header, Timestamp, V1CodesList) :-
    to_string_strict(Header, HeaderStr),
    HeaderStr \== "",
    max_webhook_header_bytes(MaxHeaderBytes),
    string_length(HeaderStr, CharLen),
    CharLen =< MaxHeaderBytes,
    \+ has_control_char(HeaderStr),
    string_codes(HeaderStr, HeaderCodes),
    phrase(utf8_codes(HeaderCodes), HeaderBytes),
    length(HeaderBytes, ByteLen),
    ByteLen >= 1,
    ByteLen =< MaxHeaderBytes,
    \+ is_whitespace_only(HeaderStr),
    split_string(HeaderStr, ",", "", RawParts),
    parse_webhook_parts(RawParts, none, [], Timestamp, V1Rev),
    Timestamp \== none,
    V1Rev \== [],
    reverse(V1Rev, V1CodesList).

parse_webhook_parts([], Ts, V1Acc, Ts, V1Acc).
parse_webhook_parts([RawPart|Rest], Ts0, V1Acc0, TsOut, V1Out) :-
    trim_ascii_spaces(RawPart, Part),
    Part \== "",
    sub_string(Part, EqPos, 1, AfterLen, "="),
    !,
    EqPos >= 1,
    AfterLen >= 1,
    sub_string(Part, 0, EqPos, _, Key),
    ValStart is EqPos + 1,
    sub_string(Part, ValStart, AfterLen, 0, Val),
    \+ has_any_whitespace(Key),
    \+ has_any_whitespace(Val),
    (   Key == "t"
    ->  Ts0 == none,
        is_valid_unix_timestamp_str(Val),
        number_string(Ts1, Val),
        V1Acc1 = V1Acc0
    ;   Key == "v1"
    ->  string_codes(Val, ValCodes),
        is_lower_hex_64(ValCodes),
        V1Acc1 = [ValCodes|V1Acc0],
        max_webhook_signatures(MaxSigs),
        length(V1Acc1, SigCount),
        SigCount =< MaxSigs,
        Ts1 = Ts0
    ;   Ts1 = Ts0,
        V1Acc1 = V1Acc0
    ),
    parse_webhook_parts(Rest, Ts1, V1Acc1, TsOut, V1Out).

trim_ascii_spaces(Str, Trimmed) :-
    string_codes(Str, Codes),
    strip_leading_spaces(Codes, NoLead),
    reverse(NoLead, Rev),
    strip_leading_spaces(Rev, RevClean),
    reverse(RevClean, Clean),
    string_codes(Trimmed, Clean).

strip_leading_spaces([0' |T], Out) :- !, strip_leading_spaces(T, Out).
strip_leading_spaces(L, L).

is_lower_hex_64(Codes) :-
    length(Codes, 64),
    all_lower_hex(Codes).

all_lower_hex([]).
all_lower_hex([C|Cs]) :-
    (   (C >= 0'0, C =< 0'9)
    ;   (C >= 0'a, C =< 0'f)
    ),
    !,
    all_lower_hex(Cs).

% Constant-time evaluation over ALL (Secret, V1) pairs with ZERO early exit.
verify_all_pairs_ct(SecretBytesList, Ts, BodyBytes, V1CodesList, MatchedFlag, MatchedSecretIdx, MatchedSigIdx) :-
    format(string(PrefixStr), "~d.", [Ts]),
    string_codes(PrefixStr, PrefixCodes),
    append(PrefixCodes, BodyBytes, SignedBytes),
    verify_secrets_ct(
        SecretBytesList, 0, SignedBytes, V1CodesList,
        0, -1, -1,
        MatchedFlag, MatchedSecretIdx, MatchedSigIdx
    ).

verify_secrets_ct([], _, _, _, Matched, SIdx, VIdx, Matched, SIdx, VIdx).
verify_secrets_ct([SecretBytes|RestSecrets], CurSIdx, SignedBytes, V1CodesList,
                  Matched0, BestS0, BestV0, MatchedOut, BestSOut, BestVOut) :-
    crypto_data_hash(SignedBytes, ExpHexAtom, [algorithm(sha256), encoding(octet), hmac(SecretBytes)]),
    atom_codes(ExpHexAtom, ExpCodes),
    verify_v1_list_ct(
        V1CodesList, 0, CurSIdx, ExpCodes,
        Matched0, BestS0, BestV0,
        Matched1, BestS1, BestV1
    ),
    NextSIdx is CurSIdx + 1,
    verify_secrets_ct(
        RestSecrets, NextSIdx, SignedBytes, V1CodesList,
        Matched1, BestS1, BestV1,
        MatchedOut, BestSOut, BestVOut
    ).

verify_v1_list_ct([], _, _, _, Matched, BestS, BestV, Matched, BestS, BestV).
verify_v1_list_ct([V1Codes|RestV1], CurVIdx, CurSIdx, ExpCodes,
                  Matched0, BestS0, BestV0, MatchedOut, BestSOut, BestVOut) :-
    ct_codes_xor_diff(ExpCodes, V1Codes, 0, Diff),
    % Pure arithmetic zero-check: Diff >= 0 => sign(Diff) in {0, 1}, MatchBit in {1, 0}.
    MatchBit is 1 - sign(Diff),
    IsFirst is (1 - Matched0) /\ MatchBit,
    Matched1 is Matched0 \/ MatchBit,
    BestS1 is BestS0 * (1 - IsFirst) + CurSIdx * IsFirst,
    BestV1 is BestV0 * (1 - IsFirst) + CurVIdx * IsFirst,
    NextVIdx is CurVIdx + 1,
    verify_v1_list_ct(
        RestV1, NextVIdx, CurSIdx, ExpCodes,
        Matched1, BestS1, BestV1,
        MatchedOut, BestSOut, BestVOut
    ).

ct_codes_xor_diff([], [], Acc, Acc).
ct_codes_xor_diff([A|As], [B|Bs], Acc0, Diff) :-
    Acc1 is Acc0 \/ (A xor B),
    ct_codes_xor_diff(As, Bs, Acc1, Diff).

%!  paymos_sign_webhook(+Secret, +Timestamp:integer, +RawBody, -Header:string) is semidet.
%
%   Generates a canonical Paymos `X-Webhook-Signature` header string
%   `"t={ts},v1={64-lower-hex}"` for testing and fixture generation.
%   Enforces positive integer Timestamp (`1..12` digits), non-empty Secret
%   without control characters, and the `1 MiB` (`1048576` bytes) payload cap.

paymos_sign_webhook(Secret, Timestamp, RawBody, Header) :-
    validate_webhook_secret_bytes(Secret, SecretBytes),
    nonvar(Timestamp),
    integer(Timestamp),
    Timestamp > 0,
    max_unix_timestamp(MaxTs),
    Timestamp =< MaxTs,
    max_webhook_payload_bytes(MaxPayload),
    body_to_bytes_bounded(RawBody, MaxPayload, BodyBytes, ok),
    format(string(PrefixStr), "~d.", [Timestamp]),
    string_codes(PrefixStr, PrefixCodes),
    append(PrefixCodes, BodyBytes, SignedBytes),
    crypto_data_hash(SignedBytes, SigHexAtom, [algorithm(sha256), encoding(octet), hmac(SecretBytes)]),
    format(string(Header), "t=~d,v1=~a", [Timestamp, SigHexAtom]),
    !.

% ============================================================================
% Public Predicate: paymos_is_safe_checkout_url/1
% ============================================================================

%!  paymos_is_safe_checkout_url(+Url) is semidet.
%
%   Strictly validates a Paymos Hosted Checkout URL.
%
%   Accepts ONLY:
%     * `https://checkout.paymos.io/invoice/{safeId}`
%     * `https://pay.paymos.io/i/{safeId}`
%   where `{safeId}` matches `^[A-Za-z0-9_-]{1,128}$` and does not embed a
%   Paymos credential prefix anchored at start or after `-`/`_`:
%   `(?:^|[-_])(?:(?:pk|rk|sk|rs)_(?:live|test)_|(?:whsec|wgt)_)`.
%
%   Rejects `@` userinfo, explicit `:port` (including `:443`), `?query`,
%   `#fragment`, `%` escapes, path traversal, control characters, and wrong
%   origins/paths.

paymos_is_safe_checkout_url(Url) :-
    to_string_strict(Url, UrlStr),
    string_codes(UrlStr, Codes),
    max_url_length(MaxLen),
    length(Codes, Len),
    Len >= 1,
    Len =< MaxLen,
    all_printable_nonws_ascii(Codes),
    \+ member(0'@, Codes),
    \+ member(0'?, Codes),
    \+ member(0'#, Codes),
    \+ member(0'%, Codes),
    \+ member(0'\\, Codes),
    match_checkout_origin_and_id(UrlStr, ExpectedAuthority, ExpectedPathPrefix, SafeId),
    validate_safe_checkout_id(SafeId),
    string_concat(ExpectedPathPrefix, SafeId, ExpectedPathStr),
    atom_string(ExpectedPathAtom, ExpectedPathStr),
    uri_components(UrlStr, uri_components(https, ExpectedAuthority, ExpectedPathAtom, Search, Fragment)),
    var(Search),
    var(Fragment),
    !.

match_checkout_origin_and_id(UrlStr, 'checkout.paymos.io', "/invoice/", SafeId) :-
    string_concat("https://checkout.paymos.io/invoice/", SafeId, UrlStr),
    !.
match_checkout_origin_and_id(UrlStr, 'pay.paymos.io', "/i/", SafeId) :-
    string_concat("https://pay.paymos.io/i/", SafeId, UrlStr).

validate_safe_checkout_id(SafeId) :-
    string_codes(SafeId, Codes),
    length(Codes, Len),
    Len >= 1,
    Len =< 128,
    all_safe_id_codes(Codes),
    string_lower(SafeId, LowerId),
    string_codes(LowerId, LowerCodes),
    \+ has_checkout_secret_prefix(LowerCodes).

all_safe_id_codes([]).
all_safe_id_codes([C|Cs]) :-
    (   (C >= 0'A, C =< 0'Z)
    ;   (C >= 0'a, C =< 0'z)
    ;   (C >= 0'0, C =< 0'9)
    ;   C == 0'_
    ;   C == 0'-
    ),
    !,
    all_safe_id_codes(Cs).

has_checkout_secret_prefix(LowerCodes) :-
    has_checkout_secret_prefix_at(LowerCodes, true).

has_checkout_secret_prefix_at([], _) :-
    !,
    fail.
has_checkout_secret_prefix_at(Codes, true) :-
    checkout_secret_prefix(Prefix),
    append(Prefix, _, Codes),
    !.
has_checkout_secret_prefix_at([C|Rest], _) :-
    (   (C == 0'- ; C == 0'_)
    ->  NextBoundary = true
    ;   NextBoundary = false
    ),
    has_checkout_secret_prefix_at(Rest, NextBoundary).

checkout_secret_prefix(Codes) :-
    member(S, [
        "pk_live_", "pk_test_",
        "rk_live_", "rk_test_",
        "sk_live_", "sk_test_",
        "rs_live_", "rs_test_",
        "whsec_", "wgt_"
    ]),
    string_codes(S, Codes).

% ============================================================================
% Public Predicate: paymos_redact_secrets/3
% ============================================================================

%!  paymos_redact_secrets(+Text, +ExtraSecrets:list, -Redacted:string) is det.
%
%   Linear-time, ReDoS-safe secret redactor.
%
%   Redaction order:
%     1. Explicit secrets from ExtraSecrets (`length >= 6`, skipping any
%        substring of `"[REDACTED]"`, expanded across verbatim, JSON-escaped,
%        slash-escaped, and RFC 3986 encodings, longest-first) BEFORE prefix
%        patterns.
%     2. `HMAC-SHA256 key:sig` credentials (including `[REDACTED]:sig` and
%        `key:[REDACTED]` after Pass 1), preserving plain prose, JSON `\"`,
%        and trailing punctuation `[.!?:]+`.
%     3. `v1=<hex>` and spaced `v1 = <hex>` (16..128 hex chars) signatures.
%     4. Paymos credential prefixes (`pk_`, `rk_`, `sk_`, `rs_`, `whsec_`,
%        `wgt_`), preserving explicit masked forms such as `pk_test_****.`
%        and trailing punctuation `[.!?:]+`.

paymos_redact_secrets(Text, ExtraSecrets, Redacted) :-
    (   to_string_strict(Text, Str),
        Str \== ""
    ->  expand_explicit_secrets(ExtraSecrets, SecretVariants),
        redact_explicit_pass(SecretVariants, Str, AfterExplicit),
        string_codes(AfterExplicit, Codes1),
        redact_hmac_codes(Codes1, false, Codes2),
        redact_v1_codes(Codes2, false, Codes3),
        redact_prefix_codes(Codes3, false, Codes4),
        string_codes(Redacted, Codes4)
    ;   Redacted = ""
    ),
    !.

expand_explicit_secrets(ExtraSecrets, SortedVariants) :-
    (   nonvar(ExtraSecrets), is_list(ExtraSecrets)
    ->  collect_explicit_variants(ExtraSecrets, RawVariants),
        sort(RawVariants, UniqueVariants),
        sort_by_desc_length(UniqueVariants, SortedVariants)
    ;   SortedVariants = []
    ).

collect_explicit_variants([], []).
collect_explicit_variants([Item|Rest], Out) :-
    (   to_string_strict(Item, Str),
        is_safe_explicit_secret(Str)
    ->  build_secret_variants(Str, Vars),
        append(Vars, Tail, Out)
    ;   Out = Tail
    ),
    collect_explicit_variants(Rest, Tail).

build_secret_variants(Raw, Variants) :-
    json_escape_string(Raw, JsonEsc),
    slash_escape_string(Raw, SlashEsc),
    slash_escape_string(JsonEsc, JsonSlashEsc),
    rfc3986_encode_string(Raw, UrlEsc),
    include_safe_variants([Raw, JsonEsc, SlashEsc, JsonSlashEsc, UrlEsc], Variants).

include_safe_variants([], []).
include_safe_variants([V|Vs], Out) :-
    (   is_safe_explicit_secret(V)
    ->  Out = [V|Rest]
    ;   Out = Rest
    ),
    include_safe_variants(Vs, Rest).

is_safe_explicit_secret(Str) :-
    min_explicit_secret_length(MinLen),
    string_length(Str, Len),
    Len >= MinLen,
    redacted_placeholder(Placeholder),
    \+ sub_string(Placeholder, _, _, _, Str).

sort_by_desc_length(Strs, Sorted) :-
    pair_neg_lengths(Strs, Keyed),
    keysort(Keyed, SortedKeyed),
    strip_keys(SortedKeyed, Sorted).

pair_neg_lengths([], []).
pair_neg_lengths([S|Ss], [NegLen-S|Rest]) :-
    string_length(S, Len),
    NegLen is -Len,
    pair_neg_lengths(Ss, Rest).

strip_keys([], []).
strip_keys([_-V|T], [V|R]) :-
    strip_keys(T, R).

redact_explicit_pass([], Str, Str).
redact_explicit_pass([Needle|Rest], Str0, StrOut) :-
    redacted_placeholder(Placeholder),
    replace_all_substr_linear(Str0, Needle, Placeholder, Str1),
    redact_explicit_pass(Rest, Str1, StrOut).

replace_all_substr_linear(Str, Needle, Replacement, Out) :-
    string_length(Needle, NLen),
    NLen > 0,
    (   sub_string(Str, _, NLen, _, Needle)
    ->  findall(Pos, sub_string(Str, Pos, NLen, _, Needle), AllPositions),
        filter_non_overlapping(AllPositions, 0, NLen, Positions),
        string_length(Str, TotalLen),
        build_replaced_parts(Positions, 0, TotalLen, NLen, Str, Replacement, Parts),
        atomics_to_string(Parts, Out)
    ;   Out = Str
    ).

filter_non_overlapping([], _, _, []).
filter_non_overlapping([Pos|Rest], MinPos, NLen, Out) :-
    (   Pos >= MinPos
    ->  Out = [Pos|Tail],
        NextMin is Pos + NLen,
        filter_non_overlapping(Rest, NextMin, NLen, Tail)
    ;   filter_non_overlapping(Rest, MinPos, NLen, Out)
    ).

build_replaced_parts([], CurPos, TotalLen, _, Str, _, Parts) :-
    RemLen is TotalLen - CurPos,
    (   RemLen > 0
    ->  sub_string(Str, CurPos, RemLen, 0, Tail),
        Parts = [Tail]
    ;   Parts = []
    ).
build_replaced_parts([Pos|Rest], CurPos, TotalLen, NLen, Str, Repl, Parts) :-
    GapLen is Pos - CurPos,
    NextPos is Pos + NLen,
    (   GapLen > 0
    ->  sub_string(Str, CurPos, GapLen, _, Gap),
        Parts = [Gap, Repl|TailParts]
    ;   Parts = [Repl|TailParts]
    ),
    build_replaced_parts(Rest, NextPos, TotalLen, NLen, Str, Repl, TailParts).

% Pass 2: Linear O(N) scan for `HMAC-SHA256 key:sig` (incl. `[REDACTED]:sig`).
redact_hmac_codes([], _, []) :- !.
redact_hmac_codes(Codes, false, Out) :-
    match_ci_ascii_prefix("hmac-sha256", Codes, MatchedScheme, AfterScheme),
    !,
    (   take_horiz_ws_plus(AfterScheme, Ws, AfterWs),
        take_hmac_key_token(AfterWs, _, [0':|AfterColon]),
        take_hmac_sig_token(AfterColon, _, Rest)
    ->  append(MatchedScheme, Ws, Prefix),
        redacted_codes(RedCodes),
        append(Prefix, RedCodes, Emitted),
        append(Emitted, TailOut, Out),
        redact_hmac_codes(Rest, false, TailOut)
    ;   append(MatchedScheme, TailOut, Out),
        redact_hmac_codes(AfterScheme, true, TailOut)
    ).
redact_hmac_codes([C|Rest], _, [C|TailOut]) :-
    code_ident_flag(C, NextIdent),
    redact_hmac_codes(Rest, NextIdent, TailOut).

take_horiz_ws_plus([C|Rest], [C|WsRest], After) :-
    is_horiz_ws(C),
    !,
    take_horiz_ws_star(Rest, WsRest, After).

take_horiz_ws_star([C|Rest], [C|WsRest], After) :-
    is_horiz_ws(C),
    !,
    take_horiz_ws_star(Rest, WsRest, After).
take_horiz_ws_star(Rest, [], Rest).

is_horiz_ws(0' ) :- !.
is_horiz_ws(0'\t).

take_hmac_key_token(Codes, RedCodes, Rest) :-
    redacted_codes(RedCodes),
    append(RedCodes, Rest, Codes),
    !.
take_hmac_key_token([C|Rest], [C|More], After) :-
    is_hmac_key_code(C),
    !,
    take_hmac_key_rest(Rest, More, After).

take_hmac_key_rest([C|Rest], [C|More], After) :-
    is_hmac_key_code(C),
    !,
    take_hmac_key_rest(Rest, More, After).
take_hmac_key_rest(Rest, [], Rest).

is_hmac_key_code(C) :-
    (   (C >= 0'A, C =< 0'Z)
    ;   (C >= 0'a, C =< 0'z)
    ;   (C >= 0'0, C =< 0'9)
    ;   C == 0'_ ; C == 0'. ; C == 0'-
    ),
    !.

take_hmac_sig_token(Codes, RedCodes, Rest) :-
    redacted_codes(RedCodes),
    append(RedCodes, Rest, Codes),
    !.
take_hmac_sig_token([0'\\, 0'/|Rest], [0'\\, 0'/|More], After) :-
    !,
    take_hmac_sig_rest(Rest, More, After).
take_hmac_sig_token([C|Rest], [C|More], After) :-
    is_hmac_sig_code(C),
    !,
    take_hmac_sig_rest(Rest, More, After).

take_hmac_sig_rest([0'\\, 0'/|Rest], [0'\\, 0'/|More], After) :-
    !,
    take_hmac_sig_rest(Rest, More, After).
take_hmac_sig_rest([C|Rest], [C|More], After) :-
    is_hmac_sig_code(C),
    !,
    take_hmac_sig_rest(Rest, More, After).
take_hmac_sig_rest(Rest, [], Rest).

is_hmac_sig_code(C) :-
    (   (C >= 0'A, C =< 0'Z)
    ;   (C >= 0'a, C =< 0'z)
    ;   (C >= 0'0, C =< 0'9)
    ;   C == 0'+ ; C == 0'/ ; C == 0'= ; C == 0'_ ; C == 0'-
    ),
    !.

% Pass 3: Linear O(N) scan for `v1=<hex>` and `v1 = <hex>` (16..128 hex chars).
redact_v1_codes([], _, []) :- !.
redact_v1_codes([0'v, 0'1|AfterV1], false, Out) :-
    !,
    take_horiz_ws_star(AfterV1, Ws1, AfterWs1),
    (   AfterWs1 = [0'=|AfterEq]
    ->  take_horiz_ws_star(AfterEq, Ws2, AfterWs2),
        take_hex_run(AfterWs2, HexRun, 0, HexLen, AfterHex),
        append([0'v, 0'1|Ws1], [0'=|Ws2], Lead),
        (   HexLen >= 16, HexLen =< 128
        ->  redacted_codes(RedCodes),
            append(Lead, RedCodes, Emitted),
            append(Emitted, TailOut, Out),
            redact_v1_codes(AfterHex, false, TailOut)
        ;   append(Lead, HexRun, Emitted),
            append(Emitted, TailOut, Out),
            (   HexLen > 0
            ->  NextIdent = true
            ;   NextIdent = false
            ),
            redact_v1_codes(AfterHex, NextIdent, TailOut)
        )
    ;   append([0'v, 0'1], Ws1, Emitted),
        append(Emitted, TailOut, Out),
        (   Ws1 == []
        ->  NextIdent = true
        ;   NextIdent = false
        ),
        redact_v1_codes(AfterWs1, NextIdent, TailOut)
    ).
redact_v1_codes([C|Rest], _, [C|TailOut]) :-
    code_ident_flag(C, NextIdent),
    redact_v1_codes(Rest, NextIdent, TailOut).

take_hex_run([C|Rest], [C|More], Len0, LenOut, After) :-
    is_hex_code(C),
    !,
    Len1 is Len0 + 1,
    take_hex_run(Rest, More, Len1, LenOut, After).
take_hex_run(Rest, [], Len, Len, Rest).

% Pass 4: Linear O(N) scan for Paymos credential prefixes (`pk_`, `rk_`, `sk_`,
% `rs_`, `whsec_`, `wgt_`), preserving `pk_test_****.` masks and `[.!?:]+`.
redact_prefix_codes([], _, []) :- !.
redact_prefix_codes(Codes, false, Out) :-
    match_cred_prefix(Codes, Kind, PrefixCodes, AfterPrefix),
    !,
    take_cred_token_tail(AfterPrefix, TokenTail, Rest),
    (   should_redact_cred_token(Kind, TokenTail)
    ->  redacted_codes(RedCodes),
        append(RedCodes, TailOut, Out),
        redact_prefix_codes(Rest, false, TailOut)
    ;   append(PrefixCodes, TokenTail, FullToken),
        append(FullToken, TailOut, Out),
        last_code_ident_flag(FullToken, NextIdent),
        redact_prefix_codes(Rest, NextIdent, TailOut)
    ).
redact_prefix_codes([C|Rest], _, [C|TailOut]) :-
    code_ident_flag(C, NextIdent),
    redact_prefix_codes(Rest, NextIdent, TailOut).

match_cred_prefix(Codes, whsec_or_wgt, Matched, Rest) :-
    (   match_ci_ascii_prefix("whsec_", Codes, Matched, Rest)
    ;   match_ci_ascii_prefix("wgt_", Codes, Matched, Rest)
    ),
    !.
match_cred_prefix(Codes, scoped_candidate, Matched, Rest) :-
    (   match_ci_ascii_prefix("pk_", Codes, Matched, Rest)
    ;   match_ci_ascii_prefix("rk_", Codes, Matched, Rest)
    ;   match_ci_ascii_prefix("sk_", Codes, Matched, Rest)
    ;   match_ci_ascii_prefix("rs_", Codes, Matched, Rest)
    ),
    !.

take_cred_token_tail([C|Rest], [C|More], After) :-
    is_cred_token_code(C),
    !,
    take_cred_token_tail(Rest, More, After).
take_cred_token_tail(Rest, [], Rest).

is_cred_token_code(C) :-
    (   (C >= 0'A, C =< 0'Z)
    ;   (C >= 0'a, C =< 0'z)
    ;   (C >= 0'0, C =< 0'9)
    ;   C == 0'_ ; C == 0'+ ; C == 0'/ ; C == 0'= ; C == 0'-
    ),
    !.

should_redact_cred_token(whsec_or_wgt, TokenTail) :-
    !,
    length(TokenTail, Len),
    Len >= 3.
should_redact_cred_token(scoped_candidate, TokenTail) :-
    (   (   match_ci_ascii_prefix("live_", TokenTail, _, Payload)
        ;   match_ci_ascii_prefix("test_", TokenTail, _, Payload)
        )
    ->  Payload \== []
    ;   length(TokenTail, Len),
        Len >= 3,
        codes_lower_ascii(TokenTail, LowerTail),
        string_codes(LowerStr, LowerTail),
        LowerStr \== "live",
        LowerStr \== "test"
    ).

last_code_ident_flag([C], Flag) :- !, code_ident_flag(C, Flag).
last_code_ident_flag([_|T], Flag) :- last_code_ident_flag(T, Flag).

code_ident_flag(C, true) :- is_ident_code(C), !.
code_ident_flag(_, false).

is_ident_code(C) :-
    (   (C >= 0'A, C =< 0'Z)
    ;   (C >= 0'a, C =< 0'z)
    ;   (C >= 0'0, C =< 0'9)
    ;   C == 0'_
    ),
    !.

redacted_codes(Codes) :-
    redacted_placeholder(Str),
    string_codes(Str, Codes).

match_ci_ascii_prefix(LowerStr, Codes, Matched, Rest) :-
    string_codes(LowerStr, LowerTarget),
    match_ci_codes(LowerTarget, Codes, Matched, Rest).

match_ci_codes([], Rest, [], Rest).
match_ci_codes([T|Ts], [C|Cs], [C|Ms], Rest) :-
    to_lower_ascii(C, T),
    match_ci_codes(Ts, Cs, Ms, Rest).

% ============================================================================
% Public Predicate: paymos_parse_problem_details/3
% ============================================================================

%!  paymos_parse_problem_details(+RawJsonOrDict, +Options, -Problem:dict) is semidet.
%
%   Strictly parses and normalizes an RFC 9457 `ProblemDetails` JSON string
%   or dict:
%     * Enforces HTTP error status `400..599` (defaults to `500` when absent;
%       fails closed on explicit out-of-range or non-integer status).
%     * Enforces `type` URI allowlist: ONLY `"about:blank"` or clean
%       `https://paymos.io/...` URIs (no userinfo, no explicit port, no
%       control chars, no dot-segment/percent traversal, no secrets); falls
%       back to `"about:blank"` otherwise.
%     * Enforces strict lowercase `code` matching `^[a-z0-9_.-]{1,64}$`
%       without embedded secrets.
%     * Caps `errors` at 50 sanitized items.
%     * Redacts secrets (using `secrets(ExtraSecrets)` from Options) and
%       strips C0/C1/DEL/`U+2028`/`U+2029` control characters from all text
%       fields.

paymos_parse_problem_details(RawJsonOrDict, Options, Problem) :-
    nonvar(RawJsonOrDict),
    valid_options_container(Options),
    resolve_problem_options(Options, Secrets, MaxBytes),
    parse_problem_input_dict(RawJsonOrDict, MaxBytes, Dict),
    has_rfc9457_field(Dict),
    extract_problem_status(Dict, Status),
    (   get_dict(type, Dict, RawType)
    ->  sanitize_problem_type_uri(RawType, Secrets, Type)
    ;   Type = "about:blank"
    ),
    extract_problem_title(Dict, Status, Secrets, Title),
    extract_problem_detail(Dict, Title, Secrets, Detail),
    BasePairs = [type-Type, title-Title, status-Status, detail-Detail],
    append_optional_problem_code(Dict, Secrets, BasePairs, P1),
    append_optional_problem_instance(Dict, Secrets, P1, P2),
    append_optional_problem_field(Dict, Secrets, P2, P3),
    append_optional_problem_errors(Dict, Secrets, P3, P4),
    append_optional_problem_trace_id(Dict, Secrets, P4, P5),
    append_optional_problem_category(Status, P5, FinalPairs),
    dict_pairs(Problem, paymos_problem, FinalPairs),
    !.

resolve_problem_options(Options, Secrets, MaxBytes) :-
    max_problem_body_bytes(HardMax),
    (   get_param_optional(Options, max_body_bytes, RawMax)
    ->  nonvar(RawMax),
        integer(RawMax),
        RawMax >= 1,
        RawMax =< HardMax,
        MaxBytes = RawMax
    ;   MaxBytes = HardMax
    ),
    (   get_param_optional(Options, secrets, RawSecrets)
    ->  nonvar(RawSecrets),
        is_list(RawSecrets),
        Secrets = RawSecrets
    ;   Secrets = []
    ).

parse_problem_input_dict(Input, _MaxBytes, Input) :-
    is_dict(Input),
    !.
parse_problem_input_dict(Input, MaxBytes, Dict) :-
    to_string_strict(Input, Str),
    \+ is_whitespace_only(Str),
    string_length(Str, CharLen),
    CharLen =< MaxBytes,
    string_codes(Str, Codes),
    phrase(utf8_codes(Codes), Bytes),
    length(Bytes, ByteLen),
    ByteLen =< MaxBytes,
    catch(
        setup_call_cleanup(
            open_string(Str, Stream),
            read_single_json_dict(Stream, Parsed),
            close(Stream)
        ),
        _,
        fail
    ),
    is_dict(Parsed),
    Dict = Parsed.

read_single_json_dict(Stream, Dict) :-
    json_read_dict(Stream, Dict, [default_tag(json), value_string_as(string)]),
    is_dict(Dict),
    stream_only_json_ws_remaining(Stream).

stream_only_json_ws_remaining(Stream) :-
    get_code(Stream, C),
    (   C =:= -1
    ->  true
    ;   (C == 0'  ; C == 0'\t ; C == 0'\n ; C == 0'\r),
        stream_only_json_ws_remaining(Stream)
    ).

has_rfc9457_field(Dict) :-
    (   get_dict(type, Dict, V), is_text(V)
    ;   get_dict(title, Dict, V), is_text(V)
    ;   get_dict(status, Dict, V), integer(V)
    ;   get_dict(detail, Dict, V), is_text(V)
    ;   get_dict(code, Dict, V), is_text(V)
    ),
    !.

extract_problem_status(Dict, Status) :-
    (   get_dict(status, Dict, RawStatus)
    ->  integer(RawStatus),
        RawStatus >= 400,
        RawStatus =< 599,
        Status = RawStatus
    ;   Status = 500
    ).

sanitize_problem_type_uri(RawType, Secrets, SafeType) :-
    (   is_safe_problem_type_uri(RawType, Secrets, TypeStr)
    ->  SafeType = TypeStr
    ;   SafeType = "about:blank"
    ).

is_safe_problem_type_uri(RawType, _Secrets, "about:blank") :-
    to_string_strict(RawType, "about:blank"),
    !.
is_safe_problem_type_uri(RawType, Secrets, TypeStr) :-
    to_string_strict(RawType, TypeStr),
    max_problem_string_len(MaxLen),
    string_codes(TypeStr, Codes),
    length(Codes, Len),
    Len >= 1,
    Len =< MaxLen,
    validate_problem_uri_codes(Codes),
    max_path_decode_passes(MaxPasses),
    validate_problem_uri_decode_passes(Codes, MaxPasses),
    string_concat("https://paymos.io", AfterHost, TypeStr),
    validate_paymos_type_suffix(AfterHost),
    uri_components(TypeStr, uri_components(https, 'paymos.io', PathAtom, _, _)),
    atom_codes(PathAtom, PathCodes),
    \+ has_dot_or_slash_anomaly(PathCodes),
    paymos_redact_secrets(TypeStr, Secrets, RedactedType),
    RedactedType == TypeStr,
    decode_percent_fully(TypeStr, DecodedType),
    paymos_redact_secrets(DecodedType, Secrets, RedactedDecoded),
    RedactedDecoded == DecodedType.

validate_problem_uri_codes(Codes) :-
    all_printable_nonws_ascii(Codes),
    \+ member(0'\\, Codes),
    \+ member(0'<, Codes),
    \+ member(0'>, Codes),
    \+ member(0'", Codes),
    \+ member(0'\', Codes),
    \+ member(0'`, Codes),
    \+ member(0'@, Codes),
    \+ has_malformed_percent(Codes),
    \+ has_percent_traversal(Codes).

validate_problem_uri_decode_passes(Codes, PassesLeft) :-
    (   PassesLeft =:= 0
    ->  \+ has_percent_traversal(Codes),
        \+ member(0'%, Codes)
    ;   decode_percent_once(Codes, Decoded, Changed),
        (   Changed == false
        ->  true
        ;   validate_problem_uri_codes(Decoded),
            NextPasses is PassesLeft - 1,
            validate_problem_uri_decode_passes(Decoded, NextPasses)
        )
    ).

validate_paymos_type_suffix("") :- !.
validate_paymos_type_suffix(Suffix) :-
    string_codes(Suffix, [First|Rest]),
    (   First == 0'/
    ->  take_until_query_or_frag([First|Rest], RawPathCodes),
        \+ has_dot_or_slash_anomaly(RawPathCodes)
    ;   (First == 0'? ; First == 0'#)
    ).

take_until_query_or_frag([], []).
take_until_query_or_frag([C|_], []) :-
    (C == 0'? ; C == 0'#),
    !.
take_until_query_or_frag([C|T], [C|R]) :-
    take_until_query_or_frag(T, R).

extract_problem_title(Dict, Status, Secrets, Title) :-
    max_problem_string_len(MaxLen),
    (   get_dict(title, Dict, RawTitle),
        is_text(RawTitle),
        to_string_strict(RawTitle, TitleStr),
        sanitize_problem_text(TitleStr, MaxLen, Secrets, CleanTitle),
        CleanTitle \== ""
    ->  Title = CleanTitle
    ;   format(string(Title), "HTTP ~d", [Status])
    ).

extract_problem_detail(Dict, FallbackTitle, Secrets, Detail) :-
    max_problem_string_len(MaxLen),
    (   get_dict(detail, Dict, RawDetail),
        is_text(RawDetail),
        to_string_strict(RawDetail, DetailStr),
        sanitize_problem_text(DetailStr, MaxLen, Secrets, CleanDetail),
        CleanDetail \== ""
    ->  Detail = CleanDetail
    ;   Detail = FallbackTitle
    ).

append_optional_problem_code(Dict, Secrets, PairsIn, PairsOut) :-
    (   get_dict(code, Dict, RawCode),
        sanitize_strict_problem_code(RawCode, Secrets, Code)
    ->  append(PairsIn, [code-Code], PairsOut)
    ;   PairsOut = PairsIn
    ).

append_optional_problem_instance(Dict, Secrets, PairsIn, PairsOut) :-
    max_problem_string_len(MaxLen),
    (   get_dict(instance, Dict, RawInst),
        is_text(RawInst),
        to_string_strict(RawInst, InstStr),
        sanitize_problem_text(InstStr, MaxLen, Secrets, CleanInst),
        CleanInst \== ""
    ->  append(PairsIn, [instance-CleanInst], PairsOut)
    ;   PairsOut = PairsIn
    ).

append_optional_problem_field(Dict, Secrets, PairsIn, PairsOut) :-
    max_problem_code_len(MaxCodeLen),
    (   get_dict(field, Dict, RawField)
    ->  (   RawField == null
        ->  append(PairsIn, [field-null], PairsOut)
        ;   is_text(RawField),
            to_string_strict(RawField, FieldStr),
            sanitize_problem_text(FieldStr, MaxCodeLen, Secrets, CleanField),
            CleanField \== ""
        ->  append(PairsIn, [field-CleanField], PairsOut)
        ;   PairsOut = PairsIn
        )
    ;   PairsOut = PairsIn
    ).

append_optional_problem_errors(Dict, Secrets, PairsIn, PairsOut) :-
    (   get_dict(errors, Dict, RawErrors),
        is_list(RawErrors)
    ->  max_problem_errors(MaxErrs),
        take_at_most(MaxErrs, RawErrors, BoundedErrors),
        sanitize_problem_error_items(BoundedErrors, Secrets, CleanErrors),
        append(PairsIn, [errors-CleanErrors], PairsOut)
    ;   PairsOut = PairsIn
    ).

append_optional_problem_trace_id(Dict, Secrets, PairsIn, PairsOut) :-
    max_problem_code_len(MaxCodeLen),
    (   get_dict(trace_id, Dict, RawTrace),
        is_text(RawTrace),
        to_string_strict(RawTrace, TraceStr),
        sanitize_problem_text(TraceStr, MaxCodeLen, Secrets, CleanTrace),
        CleanTrace \== ""
    ->  append(PairsIn, [trace_id-CleanTrace], PairsOut)
    ;   PairsOut = PairsIn
    ).

append_optional_problem_category(Status, PairsIn, PairsOut) :-
    (   paymos_http_error_category(Status, Cat)
    ->  append(PairsIn, [category-Cat], PairsOut)
    ;   PairsOut = PairsIn
    ).

sanitize_strict_problem_code(RawCode, Secrets, CodeStr) :-
    is_text(RawCode),
    to_string_strict(RawCode, CodeStr),
    string_codes(CodeStr, Codes),
    length(Codes, Len),
    Len >= 1,
    Len =< 64,
    all_safe_problem_code_chars(Codes),
    paymos_redact_secrets(CodeStr, Secrets, Redacted),
    Redacted == CodeStr.

all_safe_problem_code_chars([]).
all_safe_problem_code_chars([C|Cs]) :-
    (   (C >= 0'a, C =< 0'z)
    ;   (C >= 0'0, C =< 0'9)
    ;   C == 0'_ ; C == 0'. ; C == 0'-
    ),
    !,
    all_safe_problem_code_chars(Cs).

sanitize_problem_error_items([], _, []).
sanitize_problem_error_items([Item|Rest], Secrets, Out) :-
    (   is_dict(Item)
    ->  (   get_dict(code, Item, RawCode),
            sanitize_strict_problem_code(RawCode, Secrets, ItemCode)
        ->  true
        ;   ItemCode = ""
        ),
        max_problem_string_len(MaxStrLen),
        (   get_dict(message, Item, RawMsg),
            is_text(RawMsg)
        ->  to_string_strict(RawMsg, MsgStr),
            sanitize_problem_text(MsgStr, MaxStrLen, Secrets, ItemMsg)
        ;   ItemMsg = ""
        ),
        (   (ItemCode \== "" ; ItemMsg \== "")
        ->  max_problem_code_len(MaxCodeLen),
            (   get_dict(field, Item, RawField)
            ->  (   RawField == null
                ->  Entry = paymos_problem_error{code: ItemCode, field: null, message: ItemMsg}
                ;   is_text(RawField),
                    to_string_strict(RawField, FieldStr),
                    sanitize_problem_text(FieldStr, MaxCodeLen, Secrets, CleanField),
                    CleanField \== ""
                ->  Entry = paymos_problem_error{code: ItemCode, field: CleanField, message: ItemMsg}
                ;   Entry = paymos_problem_error{code: ItemCode, message: ItemMsg}
                )
            ;   Entry = paymos_problem_error{code: ItemCode, message: ItemMsg}
            ),
            Out = [Entry|TailOut]
        ;   Out = TailOut
        )
    ;   Out = TailOut
    ),
    sanitize_problem_error_items(Rest, Secrets, TailOut).

sanitize_problem_text(Str, MaxLen, Secrets, Clean) :-
    paymos_redact_secrets(Str, Secrets, Redacted),
    scrub_control_chars(Redacted, Scrubbed),
    string_length(Scrubbed, Len),
    (   Len > MaxLen
    ->  PrefixLen is MaxLen - 1,
        sub_string(Scrubbed, 0, PrefixLen, _, Prefix),
        string_concat(Prefix, "\u2026", Clean)
    ;   Clean = Scrubbed
    ).

scrub_control_chars(Str, Clean) :-
    string_codes(Str, Codes),
    replace_control_runs(Codes, false, CleanCodes),
    string_codes(WithSpaces, CleanCodes),
    trim_all_whitespace(WithSpaces, Clean).

replace_control_runs([], _, []).
replace_control_runs([C|Rest], InRun, Out) :-
    (   is_control_code(C)
    ->  (   InRun == true
        ->  replace_control_runs(Rest, true, Out)
        ;   Out = [0' |Tail],
            replace_control_runs(Rest, true, Tail)
        )
    ;   Out = [C|Tail],
        replace_control_runs(Rest, false, Tail)
    ).

trim_all_whitespace(Str, Trimmed) :-
    string_codes(Str, Codes),
    drop_ws_prefix(Codes, NoLead),
    reverse(NoLead, Rev),
    drop_ws_prefix(Rev, RevClean),
    reverse(RevClean, Clean),
    string_codes(Trimmed, Clean).

drop_ws_prefix([C|Rest], Out) :-
    code_type(C, space),
    !,
    drop_ws_prefix(Rest, Out).
drop_ws_prefix(L, L).

% ============================================================================
% Internal Helpers: Crypto, Encoding, Option Extraction, Byte Validation
% ============================================================================

hmac_sha256_base64(SecretStr, MessageStr, Base64Str) :-
    text_to_utf8_bytes(SecretStr, SecretBytes),
    text_to_utf8_bytes(MessageStr, MsgBytes),
    crypto_data_hash(MsgBytes, HexAtom, [algorithm(sha256), encoding(octet), hmac(SecretBytes)]),
    hex_bytes(HexAtom, RawMacBytes),
    string_codes(OctetStr, RawMacBytes),
    base64_encoded(OctetStr, Base64Str, [as(string), encoding(octet)]).

text_to_utf8_bytes(Text, Bytes) :-
    to_string_strict(Text, Str),
    string_codes(Str, Codes),
    phrase(utf8_codes(Codes), Bytes).

body_to_bytes_bounded(RawBody, _MaxBytes, [], invalid_body) :-
    var(RawBody),
    !.
body_to_bytes_bounded(RawBody, MaxBytes, Bytes, Status) :-
    (string(RawBody) ; atom(RawBody)),
    !,
    (   to_string_strict(RawBody, Str)
    ->  string_length(Str, CharLen),
        (   CharLen > MaxBytes
        ->  Bytes = [],
            Status = payload_too_large
        ;   string_codes(Str, Codes),
            phrase(utf8_codes(Codes), Bytes0),
            length(Bytes0, ByteLen),
            (   ByteLen > MaxBytes
            ->  Bytes = [],
                Status = payload_too_large
            ;   Bytes = Bytes0,
                Status = ok
            )
        )
    ;   Bytes = [],
        Status = invalid_body
    ).
body_to_bytes_bounded(RawBody, MaxBytes, Bytes, Status) :-
    is_list(RawBody),
    !,
    check_byte_list_bounded(RawBody, MaxBytes, Status),
    (   Status == ok
    ->  Bytes = RawBody
    ;   Bytes = []
    ).
body_to_bytes_bounded(_, _, [], invalid_body).

check_byte_list_bounded([], _, ok) :- !.
check_byte_list_bounded([B|Rest], Remaining, Status) :-
    (   nonvar(B), integer(B), B >= 0, B =< 255
    ->  (   Remaining =:= 0
        ->  Status = payload_too_large
        ;   NextRem is Remaining - 1,
            check_byte_list_bounded(Rest, NextRem, Status)
        )
    ;   Status = invalid_body
    ).

all_byte_values([]).
all_byte_values([B|Bs]) :-
    nonvar(B),
    integer(B),
    B >= 0,
    B =< 255,
    all_byte_values(Bs).

rfc3986_encode_string(Str, Encoded) :-
    string_codes(Str, Codes),
    phrase(utf8_codes(Codes), Bytes),
    rfc3986_encode_bytes(Bytes, EncCodes),
    string_codes(Encoded, EncCodes).

rfc3986_encode_bytes([], []).
rfc3986_encode_bytes([B|Bs], Out) :-
    (   is_rfc3986_unreserved(B)
    ->  Out = [B|Rest]
    ;   Hi is (B >> 4) /\ 0xF,
        Lo is B /\ 0xF,
        upper_hex_digit(Hi, H1),
        upper_hex_digit(Lo, H2),
        Out = [0'%, H1, H2|Rest]
    ),
    rfc3986_encode_bytes(Bs, Rest).

is_rfc3986_unreserved(B) :-
    (   (B >= 0'A, B =< 0'Z)
    ;   (B >= 0'a, B =< 0'z)
    ;   (B >= 0'0, B =< 0'9)
    ;   B == 0'- ; B == 0'. ; B == 0'_ ; B == 0'~
    ),
    !.

upper_hex_digit(N, Code) :-
    N < 10,
    !,
    Code is 0'0 + N.
upper_hex_digit(N, Code) :-
    Code is 0'A + (N - 10).

json_escape_string(Str, Escaped) :-
    string_codes(Str, Codes),
    json_escape_codes(Codes, EscCodes),
    string_codes(Escaped, EscCodes).

json_escape_codes([], []).
json_escape_codes([C|Rest], Out) :-
    json_escape_code(C, Esc),
    append(Esc, Tail, Out),
    json_escape_codes(Rest, Tail).

json_escape_code(0'", [0'\\, 0'"]) :- !.
json_escape_code(0'\\, [0'\\, 0'\\]) :- !.
json_escape_code(0'\b, [0'\\, 0'b]) :- !.
json_escape_code(0'\f, [0'\\, 0'f]) :- !.
json_escape_code(0'\n, [0'\\, 0'n]) :- !.
json_escape_code(0'\r, [0'\\, 0'r]) :- !.
json_escape_code(0'\t, [0'\\, 0't]) :- !.
json_escape_code(C, [0'\\, 0'u, 0'0, 0'0, H1, H2]) :-
    C < 0x20,
    !,
    Hi is (C >> 4) /\ 0xF,
    Lo is C /\ 0xF,
    lower_hex_digit(Hi, H1),
    lower_hex_digit(Lo, H2).
json_escape_code(C, [C]).

lower_hex_digit(N, Code) :-
    N < 10,
    !,
    Code is 0'0 + N.
lower_hex_digit(N, Code) :-
    Code is 0'a + (N - 10).

slash_escape_string(Str, Escaped) :-
    string_codes(Str, Codes),
    slash_escape_codes(Codes, EscCodes),
    string_codes(Escaped, EscCodes).

slash_escape_codes([], []).
slash_escape_codes([0'/|Rest], [0'\\, 0'/|Tail]) :-
    !,
    slash_escape_codes(Rest, Tail).
slash_escape_codes([C|Rest], [C|Tail]) :-
    slash_escape_codes(Rest, Tail).

get_param_required(Container, Key, Value) :-
    get_param_optional(Container, Key, Value),
    !.

get_param_optional(Dict, Key, Value) :-
    is_dict(Dict),
    !,
    get_dict(Key, Dict, Value).
get_param_optional(List, Key, Value) :-
    is_list(List),
    find_option_in_list(List, Key, Value).

find_option_in_list([Opt|_], Key, Value) :-
    nonvar(Opt),
    (   Opt =.. [Key, Value]
    ;   Opt = (Key=Value)
    ;   Opt = (Key-Value)
    ),
    !.
find_option_in_list([_|Rest], Key, Value) :-
    find_option_in_list(Rest, Key, Value).

is_json_sentinel_atom(null) :- !.
is_json_sentinel_atom(true) :- !.
is_json_sentinel_atom(false).

is_text(X) :-
    nonvar(X),
    (   string(X)
    ->  true
    ;   atom(X),
        \+ is_json_sentinel_atom(X)
    ).

to_string_strict(X, Str) :-
    nonvar(X),
    (   string(X)
    ->  Str = X
    ;   atom(X),
        \+ is_json_sentinel_atom(X),
        atom_string(X, Str)
    ).

has_control_char(Str) :-
    string_codes(Str, Codes),
    member(C, Codes),
    is_control_code(C),
    !.

is_control_code(C) :-
    (   (C >= 0x00, C =< 0x1F)
    ;   (C >= 0x7F, C =< 0x9F)
    ;   C == 0x2028
    ;   C == 0x2029
    ),
    !.

is_whitespace_only(Str) :-
    string_codes(Str, Codes),
    all_whitespace_codes(Codes).

all_whitespace_codes([]).
all_whitespace_codes([C|Cs]) :-
    code_type(C, space),
    all_whitespace_codes(Cs).

has_any_whitespace(Str) :-
    string_codes(Str, Codes),
    member(C, Codes),
    code_type(C, space),
    !.

is_hex_code(C) :-
    (   (C >= 0'0, C =< 0'9)
    ;   (C >= 0'a, C =< 0'f)
    ;   (C >= 0'A, C =< 0'F)
    ),
    !.

hex_value(C, V) :- C >= 0'0, C =< 0'9, !, V is C - 0'0.
hex_value(C, V) :- C >= 0'a, C =< 0'f, !, V is C - 0'a + 10.
hex_value(C, V) :- C >= 0'A, C =< 0'F, !, V is C - 0'A + 10.

to_lower_ascii(C, Lower) :-
    C >= 0'A,
    C =< 0'Z,
    !,
    Lower is C + 32.
to_lower_ascii(C, C).

codes_lower_ascii([], []).
codes_lower_ascii([C|Cs], [L|Ls]) :-
    to_lower_ascii(C, L),
    codes_lower_ascii(Cs, Ls).

split_codes_on(Codes, Sep, Parts) :-
    split_codes_on_acc(Codes, Sep, [], Parts).

split_codes_on_acc([], _, CurRev, [Cur]) :-
    reverse(CurRev, Cur).
split_codes_on_acc([Sep|Rest], Sep, CurRev, [Cur|More]) :-
    !,
    reverse(CurRev, Cur),
    split_codes_on_acc(Rest, Sep, [], More).
split_codes_on_acc([C|Rest], Sep, CurRev, Parts) :-
    split_codes_on_acc(Rest, Sep, [C|CurRev], Parts).

take_at_most(0, _, []) :- !.
take_at_most(_, [], []) :- !.
take_at_most(N, [H|T], [H|R]) :-
    N > 0,
    N1 is N - 1,
    take_at_most(N1, T, R).
