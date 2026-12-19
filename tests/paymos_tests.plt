/*  PLUnit test suite for Paymos SWI-Prolog SDK (pack: paymos)
    Verifies all 20/20 vectors from tests/fixtures/contract.json plus
    adversarial security, fail-closed, redaction, and catalog invariants.
*/

:- use_module(library(filesex), [directory_file_path/3]).
:- use_module(library(plunit)).
:- use_module(library(lists), [append/3, member/2, numlist/3]).
:- use_module(library(apply), [maplist/2, maplist/3]).
:- use_module(library(debug), [assertion/1]).
:- use_module(library(utf8), [utf8_codes/3]).

:- prolog_load_context(directory, TestDir),
   directory_file_path(PackRoot, tests, TestDir),
   directory_file_path(PackRoot, prolog, PrologDir),
   asserta(user:file_search_path(library, PrologDir)).

:- use_module(library(paymos)).

:- if(exists_source(library(json))).
:- use_module(library(json), [json_read_dict/3]).
:- else.
:- use_module(library(http/json), [json_read_dict/3]).
:- endif.

:- begin_tests(paymos).

% ----------------------------------------------------------------------------
% Fixture loader helper
% ----------------------------------------------------------------------------

load_contract(Contract) :-
    source_file(load_contract(_), TestFile),
    file_directory_name(TestFile, TestDir),
    directory_file_path(TestDir, 'fixtures/contract.json', FixturePath),
    setup_call_cleanup(
        open(FixturePath, read, Stream, [encoding(utf8)]),
        json_read_dict(Stream, Contract, [default_tag(json), value_string_as(string)]),
        close(Stream)
    ).

parse_json_string(Str, Dict) :-
    setup_call_cleanup(
        open_string(Str, Stream),
        json_read_dict(Stream, Dict, [default_tag(json), value_string_as(string)]),
        close(Stream)
    ).

dict_get_path(Val, [], Val) :- !.
dict_get_path(Dict, [KeyStr|Rest], Val) :-
    atom_string(KeyAtom, KeyStr),
    get_dict(KeyAtom, Dict, Next),
    dict_get_path(Next, Rest, Val).

format_v1_part(Sig, Part) :-
    format(string(Part), "v1=~s", [Sig]).

make_numbered_problem_error(N, _{code: "field_invalid", message: Msg}) :-
    format(string(Msg), "Err ~d", [N]).

% ============================================================================
% 1. Official SDK Conformance Vectors (20/20 from tests/fixtures/contract.json)
% ============================================================================

test(conformance_base_url) :-
    load_contract(Contract),
    paymos_base_url(BaseAtom),
    atom_string(BaseAtom, BaseStr),
    assertion(BaseStr == Contract.base_url),
    assertion(BaseAtom == 'https://api.paymos.io').

test(conformance_vector_01_post_signing) :-
    load_contract(Contract),
    V = Contract.vectors.post_signing,
    assertion(V.signature == "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="),
    paymos_sign_request_details(
        [api_key(V.api_key), api_secret(V.api_secret)],
        [method(V.method), path(V.path), query(V.query), body(V.body), timestamp(V.timestamp)],
        Details
    ),
    assertion(Details.body_sha256 == V.body_sha256),
    assertion(Details.signature == V.signature),
    assertion(Details.authorization == V.authorization),
    assertion(Details.timestamp == V.timestamp),
    paymos_sign_request(
        [api_key(V.api_key), api_secret(V.api_secret)],
        [method(V.method), path(V.path), query(V.query), body(V.body), timestamp(V.timestamp)],
        Headers
    ),
    assertion(Headers == [
        'Authorization'-V.authorization,
        'X-Request-Timestamp'-V.timestamp
    ]).

test(conformance_vector_02_post_empty_body_signing) :-
    load_contract(Contract),
    V = Contract.vectors.post_empty_body_signing,
    assertion(V.signature == "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="),
    paymos_sign_request_details(
        [api_key(V.api_key), api_secret(V.api_secret)],
        [method(V.method), path(V.path), query(V.query), body(V.body), timestamp(V.timestamp)],
        Details
    ),
    assertion(Details.body_sha256 == ""),
    assertion(Details.body_sha256 \== "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    assertion(Details.signature == V.signature),
    assertion(Details.authorization == V.authorization),
    % Omitted body and empty byte list [] must produce the exact same signature
    paymos_sign_request_details(
        [api_key(V.api_key), api_secret(V.api_secret)],
        [method(V.method), path(V.path), timestamp(V.timestamp)],
        DetailsOmitted
    ),
    assertion(DetailsOmitted.signature == V.signature),
    paymos_sign_request_details(
        [api_key(V.api_key), api_secret(V.api_secret)],
        [method(V.method), path(V.path), body([]), timestamp(V.timestamp)],
        DetailsEmptyBytes
    ),
    assertion(DetailsEmptyBytes.signature == V.signature).

test(conformance_vector_03_get_query_signing) :-
    load_contract(Contract),
    V = Contract.vectors.get_query_signing,
    assertion(V.signature == "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="),
    % Verify raw query string directly
    paymos_sign_request_details(
        [api_key(V.api_key), api_secret(V.api_secret)],
        [method(V.method), path(V.path), query(V.query), body(V.body), timestamp(V.timestamp)],
        DetailsRaw
    ),
    assertion(DetailsRaw.signature == V.signature),
    % Verify canonical query builder from unsorted multi-value params
    paymos_canonical_query(
        [status=["paid_over", "paid"], project_id="prj/a", limit=50],
        CanonicalQuery
    ),
    assertion(CanonicalQuery == V.query),
    paymos_sign_request_details(
        [api_key(V.api_key), api_secret(V.api_secret)],
        [method(V.method), path(V.path),
         query([status="paid_over", project_id="prj/a", limit=50, status="paid"]),
         timestamp(V.timestamp)],
        DetailsBuilt
    ),
    assertion(DetailsBuilt.signature == V.signature).

test(conformance_vector_04_webhook) :-
    load_contract(Contract),
    W = Contract.vectors.webhook,
    assertion(W.signature == "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"),
    paymos_verify_webhook(
        W.header,
        W.raw_body,
        [secret(W.secret), now(W.now), tolerance(W.tolerance_seconds)],
        Result
    ),
    assertion(Result = ok(Info)),
    Result = ok(Info),
    assertion(Info.timestamp == W.timestamp),
    assertion(Info.skew_seconds == 0),
    assertion(Info.matched_index == 1),
    assertion(Info.matched_secret_index == 0),
    assertion(Info.signature_count == 2),
    % Verify paymos_sign_webhook reproduces canonical single-v1 signature
    paymos_sign_webhook(W.secret, W.timestamp, W.raw_body, GeneratedHeader),
    format(string(ExpectedSingleHeader), "t=~d,v1=~s", [W.timestamp, W.signature]),
    assertion(GeneratedHeader == ExpectedSingleHeader).

test(conformance_vectors_05_to_20_all_16_ton_webhooks) :-
    load_contract(Contract),
    Ton = Contract.vectors.ton_webhooks,
    Secret = Ton.secret,
    Now = Ton.now,
    Vectors = Ton.vectors,
    length(Vectors, VecCount),
    assertion(VecCount == 16),
    forall(
        member(Vec, Vectors),
        (
            % Verify signature offline
            paymos_verify_webhook(
                Vec.header,
                Vec.raw_body,
                [secret(Secret), now(Now)],
                Res
            ),
            assertion(Res = ok(Info)),
            Res = ok(Info),
            assertion(Info.timestamp == Now),
            assertion(Info.matched_index == 0),
            assertion(Info.matched_secret_index == 0),
            % Verify signer reproduces header byte-for-byte
            paymos_sign_webhook(Secret, Now, Vec.raw_body, SignedHeader),
            assertion(SignedHeader == Vec.header),
            % Verify envelope and every expected field path in data
            parse_json_string(Vec.raw_body, Env),
            assertion(Env.event_id == Vec.event_id),
            assertion(Env.event_type == Vec.event_type),
            assertion(Env.version == Vec.version),
            atom_string(EventTypeAtom, Env.event_type),
            assertion(paymos_webhook_event(EventTypeAtom)),
            forall(
                member(Exp, Vec.expect),
                (
                    dict_get_path(Env.data, Exp.path, Actual),
                    assertion(Actual == Exp.value)
                )
            )
        )
    ).

test(conformance_problem_details_fixtures) :-
    load_contract(Contract),
    Flat = Contract.vectors.problem_details.flat,
    paymos_parse_problem_details(Flat, [], ParsedFlat),
    assertion(ParsedFlat.status == 409),
    assertion(ParsedFlat.type == "about:blank"),
    assertion(ParsedFlat.title == "Conflict"),
    assertion(ParsedFlat.detail == "Conflict."),
    assertion(ParsedFlat.code == "conflict"),
    assertion(ParsedFlat.field == "client_request_id"),
    assertion(ParsedFlat.category == conflict),

    Multi = Contract.vectors.problem_details.multi,
    paymos_parse_problem_details(Multi, [], ParsedMulti),
    assertion(ParsedMulti.status == 400),
    assertion(ParsedMulti.type == "about:blank"),
    assertion(ParsedMulti.title == "Bad Request"),
    assertion(ParsedMulti.detail == "Validation failed."),
    assertion(ParsedMulti.code == "validation_failed"),
    assertion(ParsedMulti.category == validation),
    assertion(length(ParsedMulti.errors, 1)),
    ParsedMulti.errors = [Err0],
    assertion(Err0.code == "field_required"),
    assertion(Err0.field == "address"),
    assertion(Err0.message == "Required.").

% ============================================================================
% 2. RFC 3986 Encode-Before-Sort Query Canonicalization
% ============================================================================

test(canonical_query_encode_before_sort) :-
    % Raw '/' (0x2F) > '-' (0x2D), but RFC 3986 '%2F' starts with '%' (0x25) < '-' (0x2D)
    paymos_canonical_query([tag=["a-b", "a/b", "a!b"]], Q1),
    assertion(Q1 == "?tag=a%21b&tag=a%2Fb&tag=a-b"),
    % Keys also encode before sort: 'k/1' -> 'k%2F1' < 'k-1'
    paymos_canonical_query(['k-1'="1", 'k/1'="2"], Q2),
    assertion(Q2 == "?k%2F1=2&k-1=1"),
    % Empty params -> ""
    paymos_canonical_query([], QEmpty),
    assertion(QEmpty == ""),
    paymos_canonical_query(_{}, QEmptyDict),
    assertion(QEmptyDict == ""),
    % Dict input skipping null values and preserving unreserved ~ - . _
    paymos_canonical_query(_{a: "hello world!~", skip: null, n: 42}, QDict),
    assertion(QDict == "?a=hello%20world%21~&n=42"),
    % Duplicate identical values are preserved (msort, not sort)
    paymos_canonical_query([tag="x", tag="x"], QDup),
    assertion(QDup == "?tag=x&tag=x"),
    % Finite float values are accepted without crashing
    paymos_canonical_query([amount=10.5], QFloat),
    assertion(QFloat == "?amount=10.5").

test(canonical_query_rejects_invalid_inputs) :-
    NaN is nan,
    PosInf is inf,
    NegInf is -inf,
    assertion(\+ paymos_canonical_query([""="a"], _)),
    assertion(\+ paymos_canonical_query([k=""], _)),
    assertion(\+ paymos_canonical_query([k=[]], _)),
    assertion(\+ paymos_canonical_query(["k\n"="v"], _)),
    assertion(\+ paymos_canonical_query([k="v\r\n"], _)),
    assertion(\+ paymos_canonical_query([null="a"], _)),
    assertion(\+ paymos_canonical_query([true="a"], _)),
    assertion(\+ paymos_canonical_query([false="a"], _)),
    assertion(\+ paymos_canonical_query([k=null], _)),
    assertion(\+ paymos_canonical_query([k=true], _)),
    assertion(\+ paymos_canonical_query([k=false], _)),
    assertion(\+ paymos_canonical_query([amount=NaN], _)),
    assertion(\+ paymos_canonical_query([amount=PosInf], _)),
    assertion(\+ paymos_canonical_query([amount=NegInf], _)).

% ============================================================================
% 3. Strict Path Validation & Request Signing Fail-Closed Guards
% ============================================================================

test(path_validation_valid_and_adversarial) :-
    assertion(paymos_validate_path("/v1/time")),
    assertion(paymos_validate_path('/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel')),
    assertion(paymos_validate_path("/v1/invoices/ord%2D1")),

    BadPaths = [
        "",
        "v1/time",
        "//v1/time",
        "/v1//time",
        "/v1/./time",
        "/v1/../time",
        "/..",
        "/.",
        "/v1/%2e%2e/time",
        "/v1/%2E%2E/time",
        "/v1/%252e%252e/time",
        "/v1/%25252e/time",
        "/v1/invoices%2fcancel",
        "/v1/invoices%2Fcancel",
        "/v1/invoices%5ccancel",
        "/v1/invoices%5Ccancel",
        "/v1/invoices\\cancel",
        "/v1/time?foo=bar",
        "/v1/time#frag",
        "/v1/time%3ffoo=bar",
        "/v1/time%23frag",
        "/v1/time%2",
        "/v1/time\r\nX-Injected: 1",
        "/v1/time\n",
        "/v1/time with space"
    ],
    forall(
        member(Bad, BadPaths),
        (
            assertion(\+ paymos_validate_path(Bad)),
            assertion(\+ paymos_sign_request(
                [api_key("pk_test_key"), api_secret("sk_test_secret")],
                [method("GET"), path(Bad), timestamp(1700000000)],
                _
            ))
        )
    ).

test(sign_request_fail_closed_inputs) :-
    ValidOpts = [api_key("pk_test_key"), api_secret("sk_test_secret")],
    % Timestamp validation: positive integer 1..12 digits, fail closed on null/non-positive/leading-zero/float
    forall(
        member(BadTs, [null, 0, -1, -1700000000, "0", "-1", "01700000000", "1000000000000", 1000000000000, 1700000000.5, "abc"]),
        assertion(\+ paymos_sign_request(
            ValidOpts,
            [method("GET"), path("/v1/time"), timestamp(BadTs)],
            _
        ))
    ),
    % Reject raw secret prefixes or control chars in api_key
    forall(
        member(BadKey, ["", "pk_test_key:extra", "pk test", "pk_test_key\r\n", "sk_test_secret", "sk_live_abc1", "rs_live_xyz1", "whsec_abc123", "wgt_tok123"]),
        assertion(\+ paymos_sign_request(
            [api_key(BadKey), api_secret("opaque_secret_value")],
            [method("GET"), path("/v1/time"), timestamp(1700000000)],
            _
        ))
    ),
    % Reject api_key equal to api_secret
    assertion(\+ paymos_sign_request(
        [api_key("pk_test_same"), api_secret("pk_test_same")],
        [method("GET"), path("/v1/time"), timestamp(1700000000)],
        _
    )),
    % Reject control chars or empty api_secret
    forall(
        member(BadSec, ["", "   ", "sk_test_\nsecret", "sk_test_\u0085secret", "sk_test_\u2028secret"]),
        assertion(\+ paymos_sign_request(
            [api_key("pk_test_key"), api_secret(BadSec)],
            [method("GET"), path("/v1/time"), timestamp(1700000000)],
            _
        ))
    ),
    % Reject JSON sentinel atoms (null, true, false) in api_key, api_secret, method, body
    forall(
        member(Sentinel, [null, true, false]),
        (
            assertion(\+ paymos_sign_request(
                [api_key(Sentinel), api_secret("opaque_secret_value")],
                [method("GET"), path("/v1/time"), timestamp(1700000000)],
                _
            )),
            assertion(\+ paymos_sign_request(
                [api_key("pk_test_key"), api_secret(Sentinel)],
                [method("GET"), path("/v1/time"), timestamp(1700000000)],
                _
            )),
            assertion(\+ paymos_sign_request(
                ValidOpts,
                [method(Sentinel), path("/v1/time"), timestamp(1700000000)],
                _
            )),
            assertion(\+ paymos_sign_request(
                ValidOpts,
                [method("POST"), path("/v1/invoices"), body(Sentinel), timestamp(1700000000)],
                _
            ))
        )
    ),
    % Reject raw secret embedded in path or query (raw, RFC3986-encoded, and after percent-encoded separators)
    assertion(\+ paymos_sign_request(
        [api_key("pk_test_key"), api_secret("opaque_secret_9876")],
        [method("GET"), path("/v1/invoices/opaque_secret_9876"), timestamp(1700000000)],
        _
    )),
    assertion(\+ paymos_sign_request(
        [api_key("pk_test_key"), api_secret("opaque_secret_9876")],
        [method("GET"), path("/v1/invoices"), query([ref="opaque_secret_9876"]), timestamp(1700000000)],
        _
    )),
    assertion(\+ paymos_sign_request(
        [api_key("pk_test_key"), api_secret("my/secret+val=1")],
        [method("GET"), path("/v1/invoices"), query([ref="my/secret+val=1"]), timestamp(1700000000)],
        _
    )),
    assertion(\+ paymos_sign_request(
        [api_key("pk_test_key"), api_secret("my+secret=99")],
        [method("GET"), path("/v1/invoices/my%2Bsecret%3D99"), timestamp(1700000000)],
        _
    )),
    assertion(\+ paymos_sign_request(
        ValidOpts,
        [method("GET"), path("/v1/invoices/foo%2Dsk_test_leak123"), timestamp(1700000000)],
        _
    )),
    assertion(\+ paymos_sign_request(
        ValidOpts,
        [method("GET"), path("/v1/invoices"), query("?ref=foo%20sk_test_leak123"), timestamp(1700000000)],
        _
    )),
    assertion(\+ paymos_sign_request(
        ValidOpts,
        [method("GET"), path("/v1/invoices/sk_test_leak123"), timestamp(1700000000)],
        _
    )).

% ============================================================================
% 4. Fail-Closed Constant-Time Webhook Verification & Rotation
% ============================================================================

test(webhook_rotation_and_bytes_and_utf8) :-
    Primary = "whsec_primary_key",
    Previous = "whsec_previous_key",
    Now = 1700000000,
    Body = "{\"event_id\":\"evt_rot\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"note\":\"caf\u00e9\"}}",
    paymos_sign_webhook(Primary, Now, Body, HPrimary),
    paymos_sign_webhook(Previous, Now, Body, HPrev),
    % Primary secret match
    paymos_verify_webhook(HPrimary, Body, [secret(Primary), previous_secret(Previous), now(Now)], R1),
    assertion(R1 = ok(I1)),
    R1 = ok(I1),
    assertion(I1.matched_secret_index == 0),
    assertion(I1.matched_index == 0),
    % Previous secret match during rotation
    paymos_verify_webhook(HPrev, Body, [secret(Primary), previous_secret(Previous), now(Now)], R2),
    assertion(R2 = ok(I2)),
    R2 = ok(I2),
    assertion(I2.matched_secret_index == 1),
    assertion(I2.matched_index == 0),
    % Raw UTF-8 byte list input matches identically
    string_codes(Body, BodyCodes),
    phrase(utf8_codes(BodyCodes), BodyBytes),
    paymos_verify_webhook(HPrimary, BodyBytes, [secret(Primary), now(Now)], R3),
    assertion(R3 = ok(_)),
    % Non-ASCII UTF-8 secret round-trip
    Utf8Secret = "whsec_caf\u00e9_secret",
    paymos_sign_webhook(Utf8Secret, Now, Body, HUtf8),
    paymos_verify_webhook(HUtf8, Body, [secret(Utf8Secret), now(Now)], R4),
    assertion(R4 = ok(_)).

test(webhook_fail_closed_adversarial_cases) :-
    Secret = "whsec_primary_key",
    Now = 1700000000,
    Body = "{\"event_id\":\"evt_1\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{}}",
    paymos_sign_webhook(Secret, Now, Body, ValidHeader),
    sub_string(ValidHeader, _, 64, 0, ValidSig),
    string_upper(ValidSig, UpperSig),

    % Missing / non-positive / non-integer now
    paymos_verify_webhook(ValidHeader, Body, [secret(Secret)], RNoNow),
    assertion(RNoNow = error(invalid_timestamp, _)),
    forall(
        member(BadNow, [null, 0, -1, -100, 1700000000.0, "1700000000", 1000000000000]),
        (
            paymos_verify_webhook(ValidHeader, Body, [secret(Secret), now(BadNow)], RBadNow),
            assertion(RBadNow = error(invalid_timestamp, _))
        )
    ),

    % Negative / invalid explicit tolerance
    forall(
        member(BadTol, [-1, -300, null, "300", 300.5, 86401]),
        (
            paymos_verify_webhook(ValidHeader, Body, [secret(Secret), now(Now), tolerance(BadTol)], RBadTol),
            assertion(RBadTol = error(invalid_tolerance, _))
        )
    ),

    % Skew boundaries (default 300s and explicit 0s)
    NowAtEdge is Now + 300,
    NowOverEdge is Now + 301,
    NowPastOverEdge is Now - 301,
    paymos_verify_webhook(ValidHeader, Body, [secret(Secret), now(NowAtEdge)], REdgeOk),
    assertion(REdgeOk = ok(_)),
    paymos_verify_webhook(ValidHeader, Body, [secret(Secret), now(NowOverEdge)], ROver),
    assertion(ROver = error(timestamp_skew, _)),
    paymos_verify_webhook(ValidHeader, Body, [secret(Secret), now(NowPastOverEdge)], RPastOver),
    assertion(RPastOver = error(timestamp_skew, _)),
    paymos_verify_webhook(ValidHeader, Body, [secret(Secret), now(Now), tolerance(0)], RTolZeroOk),
    assertion(RTolZeroOk = ok(_)),
    NowPlus1 is Now + 1,
    paymos_verify_webhook(ValidHeader, Body, [secret(Secret), now(NowPlus1), tolerance(0)], RTolZeroFail),
    assertion(RTolZeroFail = error(timestamp_skew, _)),

    % Empty / whitespace / control-char / JSON-sentinel secrets
    paymos_verify_webhook(ValidHeader, Body, [now(Now)], RNoSec),
    assertion(RNoSec = error(empty_secret, _)),
    forall(
        member(BadSec, ["", "   ", "whsec_a\nb", "whsec_a\u0085b", null, true, false]),
        (
            paymos_verify_webhook(ValidHeader, Body, [secret(BadSec), now(Now)], RBadSec),
            assertion(RBadSec = error(empty_secret, _)),
            paymos_verify_webhook(ValidHeader, Body, [secrets([BadSec]), now(Now)], RBadSecList),
            assertion(RBadSecList = error(empty_secret, _)),
            assertion(\+ paymos_sign_webhook(BadSec, Now, Body, _))
        )
    ),
    % Reject sentinel atoms as webhook header or body
    forall(
        member(Sentinel, [null, true, false]),
        (
            paymos_verify_webhook(Sentinel, Body, [secret(Secret), now(Now)], RSentH),
            assertion(RSentH = error(malformed_header, _)),
            paymos_verify_webhook(ValidHeader, Sentinel, [secret(Secret), now(Now)], RSentB),
            assertion(RSentB = error(invalid_body, _))
        )
    ),

    % Malformed headers: missing t=, duplicate t=, leading-zero t=, t<=0, uppercase hex,
    % wrong length, whitespace around '=', control chars (\r\n, \u0080-\u009f, \u2028-\u2029)
    sub_string(ValidSig, 0, 63, _, ShortSig),
    string_concat(ValidSig, "a", LongSig),
    format(string(H_NoT), "v1=~s", [ValidSig]),
    format(string(H_DupT), "t=~d,t=~d,v1=~s", [Now, Now, ValidSig]),
    format(string(H_LeadZero), "t=0~d,v1=~s", [Now, ValidSig]),
    format(string(H_ZeroT), "t=0,v1=~s", [ValidSig]),
    format(string(H_NegT), "t=-1,v1=~s", [ValidSig]),
    format(string(H_Upper), "t=~d,v1=~s", [Now, UpperSig]),
    format(string(H_Short), "t=~d,v1=~s", [Now, ShortSig]),
    format(string(H_Long), "t=~d,v1=~s", [Now, LongSig]),
    format(string(H_NoV1), "t=~d", [Now]),
    format(string(H_SpaceEq1), "t = ~d,v1=~s", [Now, ValidSig]),
    format(string(H_SpaceEq2), "t=~d,v1 = ~s", [Now, ValidSig]),
    format(string(H_TrailComma), "t=~d,v1=~s,", [Now, ValidSig]),
    format(string(H_CRLF), "t=~d,v1=~s\r\n", [Now, ValidSig]),
    format(string(H_C1_80), "t=~d,v1=~s\u0080", [Now, ValidSig]),
    format(string(H_C1_9F), "t=~d,v1=~s\u009f", [Now, ValidSig]),
    format(string(H_LS), "t=~d,v1=~s\u2028", [Now, ValidSig]),
    format(string(H_PS), "t=~d,v1=~s\u2029", [Now, ValidSig]),
    forall(
        member(BadH, [
            "", H_NoT, H_DupT, H_LeadZero, H_ZeroT, H_NegT, H_Upper, H_Short,
            H_Long, H_NoV1, H_SpaceEq1, H_SpaceEq2, H_TrailComma,
            H_CRLF, H_C1_80, H_C1_9F, H_LS, H_PS
        ]),
        (
            paymos_verify_webhook(BadH, Body, [secret(Secret), now(Now)], RBadH),
            assertion(RBadH = error(malformed_header, _))
        )
    ),

    % Max 16 v1= entries accepted; 17 v1= entries rejected
    DummySig = "0000000000000000000000000000000000000000000000000000000000000000",
    length(Dummy15, 15),
    maplist(=(DummySig), Dummy15),
    append(Dummy15, [ValidSig], Sigs16),
    maplist(format_v1_part, Sigs16, Parts16),
    atomics_to_string(Parts16, ",", Joined16),
    format(string(H16), "t=~d,~s", [Now, Joined16]),
    paymos_verify_webhook(H16, Body, [secret(Secret), now(Now)], R16),
    assertion(R16 = ok(Info16)),
    R16 = ok(Info16),
    assertion(Info16.matched_index == 15),
    assertion(Info16.signature_count == 16),

    format(string(H17), "~s,v1=~s", [H16, DummySig]),
    paymos_verify_webhook(H17, Body, [secret(Secret), now(Now)], R17),
    assertion(R17 = error(malformed_header, _)),

    % Header > 4096 bytes rejected
    length(Pad4096, 4096),
    maplist(=(0'a), Pad4096),
    string_codes(PadStr, Pad4096),
    format(string(HOversized), "~s,x=~s", [ValidHeader, PadStr]),
    paymos_verify_webhook(HOversized, Body, [secret(Secret), now(Now)], RBigH),
    assertion(RBigH = error(malformed_header, _)),

    % Payload > 1 MiB (1048577 bytes) rejected by both verifier and signer
    length(BigCodes, 1048577),
    maplist(=(0'a), BigCodes),
    string_codes(BigStr, BigCodes),
    paymos_verify_webhook(ValidHeader, BigStr, [secret(Secret), now(Now)], RBigStr),
    assertion(RBigStr = error(payload_too_large, _)),
    paymos_verify_webhook(ValidHeader, BigCodes, [secret(Secret), now(Now)], RBigBytes),
    assertion(RBigBytes = error(payload_too_large, _)),
    assertion(\+ paymos_sign_webhook(Secret, Now, BigStr, _)),
    assertion(\+ paymos_sign_webhook(Secret, 0, Body, _)),
    assertion(\+ paymos_sign_webhook(Secret, -5, Body, _)),

    % Signature mismatch on tampered body
    string_concat(Body, " ", TamperedBody),
    paymos_verify_webhook(ValidHeader, TamperedBody, [secret(Secret), now(Now)], RMismatch),
    assertion(RMismatch = error(signature_mismatch, _)).

% ============================================================================
% 5. Strict Checkout URL Validator (False-Positive Safe & Secret-Prefix Safe)
% ============================================================================

test(checkout_url_valid_and_false_positive_safe) :-
    ValidUrls = [
        "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX",
        "https://pay.paymos.io/i/inv_prod_1",
        "https://checkout.paymos.io/invoice/inv_orders_test_123",
        "https://pay.paymos.io/i/inv_orders_test_123",
        "https://checkout.paymos.io/invoice/inv_users_live_789",
        "https://pay.paymos.io/i/inv_users_live_789",
        "https://checkout.paymos.io/invoice/inv_Park_test_42",
        "https://pay.paymos.io/i/inv_Park_test_42"
    ],
    forall(member(U, ValidUrls), assertion(paymos_is_safe_checkout_url(U))).

test(checkout_url_rejects_unsafe_and_secret_prefixes) :-
    atomics_to_string(["https://paymos.io", "/pay/inv_1"], BadPayPath),
    atomics_to_string(["https://paymos.io", "/i/inv_1"], BadShortPath),
    length(Id129Codes, 129),
    maplist(=(0'a), Id129Codes),
    string_codes(Id129, Id129Codes),
    string_concat("https://checkout.paymos.io/invoice/", Id129, TooLongIdUrl),
    BadUrls = [
        "http://checkout.paymos.io/invoice/inv_1",
        "https://checkout.paymos.io:443/invoice/inv_1",
        "https://checkout.paymos.io:8443/invoice/inv_1",
        "https://checkout.paymos.io:/invoice/inv_1",
        "https://user@checkout.paymos.io/invoice/inv_1",
        "https://checkout.paymos.io/invoice/inv_1?foo=bar",
        "https://checkout.paymos.io/invoice/inv_1#frag",
        "https://checkout.paymos.io/invoice/../inv_1",
        "https://checkout.paymos.io/invoice/%2e%2e/inv_1",
        "https://checkout.paymos.io/i/inv_1",
        "https://pay.paymos.io/invoice/inv_1",
        "https://checkout.paymos.io/invoice/",
        "https://pay.paymos.io/i/",
        BadPayPath,
        BadShortPath,
        TooLongIdUrl,
        "https://checkout.paymos.io/invoice/sk_test_secret",
        "https://checkout.paymos.io/invoice/inv_sk_test_secret",
        "https://checkout.paymos.io/invoice/inv-pk_live_abc123",
        "https://checkout.paymos.io/invoice/whsec_test_secret",
        "https://checkout.paymos.io/invoice/inv_whsec_abc",
        "https://checkout.paymos.io/invoice/wgt_token123",
        "https://pay.paymos.io/i/inv-RS_LIVE_99",
        "https://pay.paymos.io/i/inv_rk_test_77"
    ],
    forall(member(U, BadUrls), assertion(\+ paymos_is_safe_checkout_url(U))).

% ============================================================================
% 6. Linear-Time Secret Redactor Edge Cases
% ============================================================================

test(redact_secrets_explicit_hmac_v1_prefixes_masks_and_punctuation) :-
    % Explicit secret BEFORE prefix patterns (no leaked suffix)
    Explicit = "pk_test_abc:extra_opaque_tail",
    format(string(In1), "Failed with ~s done.", [Explicit]),
    paymos_redact_secrets(In1, [Explicit], Out1),
    assertion(Out1 == "Failed with [REDACTED] done."),

    % Short secrets (< 6 chars) and substrings of [REDACTED] are ignored
    paymos_redact_secrets("Keep abc and [REDACTED] intact", ["abc", "REDACTED", "REDACT"], Out2),
    assertion(Out2 == "Keep abc and [REDACTED] intact"),

    % HMAC-SHA256 key:sig AND HMAC-SHA256 [REDACTED]:sig, preserving prose, JSON \", \/ sigs, and trailing [.!?:]+
    paymos_redact_secrets("Paymos uses HMAC-SHA256 signing for API requests.", [], OutProse),
    assertion(OutProse == "Paymos uses HMAC-SHA256 signing for API requests."),
    paymos_redact_secrets("HMAC-SHA256 [REDACTED]: ok", [], OutPreRedactedProse),
    assertion(OutPreRedactedProse == "HMAC-SHA256 [REDACTED]: ok"),
    paymos_redact_secrets("\\\"Authorization\\\": \\\"HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=\\\"", [], OutJsonHmac),
    assertion(OutJsonHmac == "\\\"Authorization\\\": \\\"HMAC-SHA256 [REDACTED]\\\""),
    paymos_redact_secrets("\\\"Authorization\\\": \\\"HMAC-SHA256 pk_test_key:3vOr\\/bIyVDPQWapX33E1H5tdzAseP+orHIX0q\\/HNuR8=\\\"", [], OutJsonSlashHmac),
    assertion(OutJsonSlashHmac == "\\\"Authorization\\\": \\\"HMAC-SHA256 [REDACTED]\\\""),
    paymos_redact_secrets("Failed: HMAC-SHA256 [REDACTED]:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=.", [], OutPreRedacted),
    assertion(OutPreRedacted == "Failed: HMAC-SHA256 [REDACTED]."),
    paymos_redact_secrets("Header HMAC-SHA256 pk_test_key:sig123?!", ["pk_test_key"], OutTrailPunct),
    assertion(OutTrailPunct == "Header HMAC-SHA256 [REDACTED]?!"),
    % Sentinel atoms passed as text return "" rather than "null"/"true"/"false"
    paymos_redact_secrets(null, [], OutNull),
    assertion(OutNull == ""),
    paymos_redact_secrets(true, [], OutTrue),
    assertion(OutTrue == ""),
    paymos_redact_secrets(false, [], OutFalse),
    assertion(OutFalse == ""),

    % Spaced and unspaced v1=<hex> with trailing punctuation
    SigHex = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
    format(string(InV1a), "t=1700000000,v1=~s.", [SigHex]),
    paymos_redact_secrets(InV1a, [], OutV1a),
    assertion(OutV1a == "t=1700000000,v1=[REDACTED]."),
    format(string(InV1b), "header v1 = ~s!", [SigHex]),
    paymos_redact_secrets(InV1b, [], OutV1b),
    assertion(OutV1b == "header v1 = [REDACTED]!"),

    % All 6 credential prefixes redacted while preserving pk_test_****. masks and trailing [.!?:]+
    InPrefixes = "keys: pk_test_key. rk_live_abcd! sk_test_secret? rs_live_xyz1: whsec_test_secret. wgt_tok1234! masks: pk_test_****. pk_live_*** rk_test_**** whsec_****.",
    paymos_redact_secrets(InPrefixes, [], OutPrefixes),
    assertion(OutPrefixes == "keys: [REDACTED]. [REDACTED]! [REDACTED]? [REDACTED]: [REDACTED]. [REDACTED]! masks: pk_test_****. pk_live_*** rk_test_**** whsec_****.").

test(redact_secrets_linear_time_adversarial_100kb) :-
    length(ChunkList, 2000),
    maplist(=("HMAC-SHA256 v1 = pk_test_**** "), ChunkList),
    atomics_to_string(ChunkList, Adversarial),
    get_time(T0),
    paymos_redact_secrets(Adversarial, ["opaque_secret_val"], Out),
    get_time(T1),
    Elapsed is T1 - T0,
    assertion(Out == Adversarial),
    assertion(Elapsed < 2.0).

% ============================================================================
% 7. Strict RFC 9457 ProblemDetails Parser / Normalizer
% ============================================================================

test(problem_details_uri_allowlist_bounds_and_redaction) :-
    % Valid paymos.io type URI preserved, secrets redacted, control chars stripped
    JsonOk = "{\"type\":\"https://paymos.io/docs/errors/codes#invalid_signature\",\"title\":\"Unauthorized\\r\\n\",\"status\":401,\"detail\":\"Rejected pk_test_leaked123 and custom_tok_999\\u0085\\u2028end\",\"code\":\"invalid_signature\"}",
    paymos_parse_problem_details(JsonOk, [secrets(["custom_tok_999"])], P1),
    assertion(P1.type == "https://paymos.io/docs/errors/codes#invalid_signature"),
    assertion(P1.title == "Unauthorized"),
    assertion(P1.status == 401),
    assertion(P1.code == "invalid_signature"),
    assertion(P1.category == authentication),
    assertion(\+ sub_string(P1.detail, _, _, _, "pk_test_leaked123")),
    assertion(\+ sub_string(P1.detail, _, _, _, "custom_tok_999")),
    assertion(sub_string(P1.detail, _, _, _, "[REDACTED]")),

    % Disallowed type URIs (including malformed %ZZ and encoded %0d%0a header injection) fall back to about:blank
    atomics_to_string(["https://paymos.io", "/docs/%2e%2e/secret"], BadTraversalType),
    atomics_to_string(["https://paymos.io", "/docs/errors/codes#err%ZZ"], BadMalformedPctType),
    atomics_to_string(["https://paymos.io", "/docs/errors/codes#x%0d%0aSet-Cookie:a=b"], BadCrlfPctType),
    forall(
        member(BadType, [
            "https://evil.example/err",
            "https://paymos.io:443/docs/errors/codes#x",
            "https://paymos.io.evil.example/docs",
            "https://user@paymos.io/docs/errors/codes#x",
            BadTraversalType,
            BadMalformedPctType,
            BadCrlfPctType,
            "https://paymos.io/docs/errors/codes#pk_test_leaked123"
        ]),
        (
            paymos_parse_problem_details(
                _{type: BadType, status: 400, title: "Bad Request", detail: "Invalid."},
                [],
                PBadType
            ),
            assertion(PBadType.type == "about:blank")
        )
    ),

    % JSON booleans are not coerced to text, and control-char-only fields fall back / omit
    paymos_parse_problem_details(
        "{\"status\":400,\"title\":true,\"detail\":false,\"instance\":\"\\u0000\\u0085\",\"trace_id\":\"\\u2028\"}",
        [],
        PBoolCtrl
    ),
    assertion(PBoolCtrl.title == "HTTP 400"),
    assertion(PBoolCtrl.detail == "HTTP 400"),
    assertion(\+ get_dict(instance, PBoolCtrl, _)),
    assertion(\+ get_dict(trace_id, PBoolCtrl, _)),
    paymos_parse_problem_details(
        "{\"status\":422,\"title\":\"\\u0000\\u0085\\u2028\",\"detail\":\"\\u0007\\u009f\",\"field\":\"\\u0000\\u2028 \",\"errors\":[{\"code\":\"field_invalid\",\"field\":\"\\u0085\\t\",\"message\":\"Invalid.\"},{\"code\":\"field_null\",\"field\":null,\"message\":\"Null field.\"}]}",
        [],
        PCtrlOnly
    ),
    assertion(PCtrlOnly.title == "HTTP 422"),
    assertion(PCtrlOnly.detail == "HTTP 422"),
    assertion(\+ get_dict(field, PCtrlOnly, _)),
    PCtrlOnly.errors = [ErrCtrlField, ErrNullField],
    assertion(\+ get_dict(field, ErrCtrlField, _)),
    assertion(ErrNullField.field == null),
    paymos_parse_problem_details(
        "{\"status\":400,\"title\":\"Bad\",\"field\":null}",
        [],
        PTopNullField
    ),
    assertion(PTopNullField.field == null),
    assertion(\+ paymos_parse_problem_details("{\"title\":true}", [], _)),

    % Trailing garbage after valid JSON object fails closed (while trailing JSON whitespace is allowed)
    assertion(\+ paymos_parse_problem_details("{\"status\":400} trailing garbage", [], _)),
    assertion(\+ paymos_parse_problem_details("{\"status\":400}{}", [], _)),
    paymos_parse_problem_details("{\"status\":400,\"title\":\"Bad Request\"}  \r\n\t", [], PTrailingWs),
    assertion(PTrailingWs.status == 400),

    % Invalid status outside 400..599 fails closed
    forall(
        member(BadStatus, [200, 302, 399, 600, 999, "400", null]),
        assertion(\+ paymos_parse_problem_details(
            _{type: "about:blank", status: BadStatus, title: "Err"},
            [],
            _
        ))
    ),

    % Invalid/uppercase code omitted; valid lowercase code kept
    paymos_parse_problem_details(_{status: 400, title: "Bad", code: "UPPER_CASE"}, [], PUpper),
    assertion(\+ get_dict(code, PUpper, _)),
    paymos_parse_problem_details(_{status: 400, title: "Bad", code: "pk_test_leak1"}, [], PSecretCode),
    assertion(\+ get_dict(code, PSecretCode, _)),

    % Errors array capped at 50 items
    numlist(1, 65, Nums),
    maplist(make_numbered_problem_error, Nums, Errs65),
    paymos_parse_problem_details(_{status: 400, title: "Validation", errors: Errs65}, [], PCapped),
    length(PCapped.errors, CappedLen),
    assertion(CappedLen == 50),

    % Malformed JSON & non-object JSON fail closed
    assertion(\+ paymos_parse_problem_details("not-json", [], _)),
    assertion(\+ paymos_parse_problem_details("[]", [], _)),
    assertion(\+ paymos_parse_problem_details("{\"foo\":\"bar\"}", [], _)).

% ============================================================================
% 8. Canonical Paymos Catalog Exact Counts & Invariants
% ============================================================================

test(catalog_exact_counts_and_invariants) :-
    % 4 stablecoins (2dp) strictly separated from gold-backed XAUT (6dp)
    paymos_stablecoins(Stables),
    assertion(Stables == ['USDT', 'USDC', 'USD1', 'DAI']),
    forall(
        member(S, Stables),
        (
            assertion(paymos_stablecoin(S)),
            assertion(\+ paymos_gold_backed_asset(S)),
            assertion(paymos_accepted_asset(S)),
            assertion(paymos_asset_decimals(S, 2))
        )
    ),
    paymos_gold_backed_assets(Gold),
    GoldAsset = 'XAUT',
    assertion(Gold == [GoldAsset]),
    assertion(paymos_gold_backed_asset(GoldAsset)),
    assertion(\+ paymos_stablecoin(GoldAsset)),
    assertion(paymos_accepted_asset(GoldAsset)),
    assertion(paymos_asset_decimals(GoldAsset, 6)),
    paymos_accepted_assets(Accepted),
    assertion(length(Accepted, 5)),

    % 13 deposit networks / 11 withdrawal networks (NEAR and SUI deposit-only)
    paymos_deposit_networks(DepNets),
    paymos_withdrawal_networks(WdrNets),
    paymos_deposit_only_networks(DepOnly),
    assertion(length(DepNets, 13)),
    assertion(length(WdrNets, 11)),
    assertion(DepOnly == ['NEAR', 'SUI']),
    forall(
        member(N, WdrNets),
        (
            assertion(paymos_deposit_network(N)),
            assertion(paymos_withdrawal_network(N)),
            assertion(\+ paymos_deposit_only_network(N))
        )
    ),
    forall(
        member(N, ['NEAR', 'SUI']),
        (
            assertion(paymos_deposit_network(N)),
            assertion(\+ paymos_withdrawal_network(N)),
            assertion(paymos_deposit_only_network(N))
        )
    ),

    % 9 InvoiceStatus values
    paymos_invoice_statuses(Statuses),
    sort(Statuses, UniqueStatuses),
    assertion(length(Statuses, 9)),
    assertion(length(UniqueStatuses, 9)),
    forall(member(St, Statuses), assertion(paymos_invoice_status(St))),

    % 18 webhook event types
    paymos_webhook_events(Events),
    sort(Events, UniqueEvents),
    assertion(length(Events, 18)),
    assertion(length(UniqueEvents, 18)),
    forall(member(Ev, Events), assertion(paymos_webhook_event(Ev))),

    % 45 ISO 4217 fiat currencies: 4x0dp, 2x3dp, 39x2dp
    paymos_fiat_currencies(Fiats),
    sort(Fiats, UniqueFiats),
    assertion(length(Fiats, 45)),
    assertion(length(UniqueFiats, 45)),
    findall(C, paymos_fiat_currency(C, 0), ZeroDp),
    findall(C, paymos_fiat_currency(C, 3), ThreeDp),
    findall(C, paymos_fiat_currency(C, 2), TwoDp),
    sort(ZeroDp, ZeroSorted),
    sort(ThreeDp, ThreeSorted),
    assertion(ZeroSorted == ['CLP', 'JPY', 'KRW', 'VND']),
    assertion(ThreeSorted == ['BHD', 'KWD']),
    assertion(length(TwoDp, 39)),
    forall(
        member(Code, Fiats),
        (
            atom_codes(Code, CodeChars),
            assertion(length(CodeChars, 3)),
            forall(member(Ch, CodeChars), assertion((Ch >= 0'A, Ch =< 0'Z)))
        )
    ).

:- end_tests(paymos).
