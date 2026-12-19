/*  Part of Paymos SWI-Prolog SDK (pack: paymos)
    Author:        Alex Volkov <alex@paymos.io>
    Maintainer:    Paymos Labs <support@paymos.io>
    WWW:           https://paymos.io/docs/server-sdks
    Copyright (c)  2026 Paymos Labs
    License:       MIT
*/

:- module(paymos_catalog, [
    paymos_base_url/1,
    paymos_checkout_origin/1,
    paymos_pay_origin/1,
    paymos_app_origin/1,
    paymos_problem_type_base/1,
    paymos_stablecoin/1,
    paymos_stablecoins/1,
    paymos_gold_backed_asset/1,
    paymos_gold_backed_assets/1,
    paymos_accepted_asset/1,
    paymos_accepted_assets/1,
    paymos_asset_decimals/2,
    paymos_deposit_network/1,
    paymos_deposit_networks/1,
    paymos_withdrawal_network/1,
    paymos_withdrawal_networks/1,
    paymos_deposit_only_network/1,
    paymos_deposit_only_networks/1,
    paymos_invoice_status/1,
    paymos_invoice_statuses/1,
    paymos_webhook_event/1,
    paymos_webhook_events/1,
    paymos_fiat_currency/2,
    paymos_fiat_currencies/1,
    paymos_http_error_category/2
]).

/** <module> Canonical Paymos product catalog

Canonical facts and enumerations for the Paymos custodial crypto payment
processor:

  * Single shared Merchant API origin (`https://api.paymos.io`) for both
    Sandbox and Production keys.
  * 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2 decimal places) strictly
    separated from gold-backed `XAUT` (6 decimal places).
  * 13 mainnet deposit networks and 11 withdrawal networks (`NEAR` and `SUI`
    are deposit-only).
  * 9 canonical invoice statuses and 18 webhook event types.
  * 45 supported ISO 4217 fiat invoice-pricing currencies and exact minor-unit
    decimal places (4 zero-decimal, 2 three-decimal, 39 two-decimal).

@author Alex Volkov <alex@paymos.io>
@license MIT
*/

%!  paymos_base_url(-Url:atom) is det.
%
%   Single shared Paymos Merchant API base URL for both Sandbox
%   (`pk_test_*` / `rk_test_*`) and Production (`pk_live_*` / `rk_live_*`).

paymos_base_url('https://api.paymos.io').

%!  paymos_checkout_origin(-Origin:atom) is det.
%
%   Official Paymos Hosted Checkout origin (`https://checkout.paymos.io`).

paymos_checkout_origin('https://checkout.paymos.io').

%!  paymos_pay_origin(-Origin:atom) is det.
%
%   Official Paymos short Hosted Checkout origin (`https://pay.paymos.io`).

paymos_pay_origin('https://pay.paymos.io').

%!  paymos_app_origin(-Origin:atom) is det.
%
%   Official Paymos Merchant Dashboard origin (`https://app.paymos.io`).

paymos_app_origin('https://app.paymos.io').

%!  paymos_problem_type_base(-BaseUri:atom) is det.
%
%   Base URI for Paymos RFC 9457 ProblemDetails `type` references.

paymos_problem_type_base('https://paymos.io/docs/errors/codes#').

%!  paymos_stablecoin(?Asset:atom) is nondet.
%
%   True when Asset is one of the 4 supported Paymos stablecoins
%   (`USDT`, `USDC`, `USD1`, `DAI`, 2 invoice decimal places).
%   Gold-backed `XAUT` is tracked separately via paymos_gold_backed_asset/1.

paymos_stablecoin('USDT').
paymos_stablecoin('USDC').
paymos_stablecoin('USD1').
paymos_stablecoin('DAI').

%!  paymos_stablecoins(-Assets:list(atom)) is det.
%
%   Returns all 4 supported Paymos stablecoins.

paymos_stablecoins(['USDT', 'USDC', 'USD1', 'DAI']).

%!  paymos_gold_backed_asset(?Asset:atom) is nondet.
%
%   True when Asset is the Paymos gold-backed asset (`XAUT`, 6 invoice
%   decimal places).

paymos_gold_backed_asset('XAUT').

%!  paymos_gold_backed_assets(-Assets:list(atom)) is det.
%
%   Returns the list of supported Paymos gold-backed assets (`['XAUT']`).

paymos_gold_backed_assets(['XAUT']).

%!  paymos_accepted_asset(?Asset:atom) is nondet.
%
%   True when Asset is one of the 5 accepted Paymos crypto assets:
%   4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`.

paymos_accepted_asset(Asset) :-
    paymos_stablecoin(Asset).
paymos_accepted_asset(Asset) :-
    paymos_gold_backed_asset(Asset).

%!  paymos_accepted_assets(-Assets:list(atom)) is det.
%
%   Returns all 5 accepted Paymos crypto assets.

paymos_accepted_assets(['USDT', 'USDC', 'USD1', 'DAI', 'XAUT']).

%!  paymos_asset_decimals(?Asset:atom, ?Decimals:integer) is nondet.
%
%   Invoice decimal precision per accepted Paymos asset: 2 for each of the
%   4 stablecoins and 6 for gold-backed `XAUT`.

paymos_asset_decimals('USDT', 2).
paymos_asset_decimals('USDC', 2).
paymos_asset_decimals('USD1', 2).
paymos_asset_decimals('DAI', 2).
paymos_asset_decimals('XAUT', 6).

%!  paymos_deposit_network(?Network:atom) is nondet.
%
%   True when Network is one of the 13 mainnet networks supported for
%   Paymos deposits (invoices and Payment Channels).

paymos_deposit_network('TRC20').
paymos_deposit_network('ERC20').
paymos_deposit_network('BEP20').
paymos_deposit_network('POLYGON').
paymos_deposit_network('ARBITRUM').
paymos_deposit_network('OPTIMISM').
paymos_deposit_network('BASE').
paymos_deposit_network('TON').
paymos_deposit_network('AVAX').
paymos_deposit_network('SOL').
paymos_deposit_network('NEAR').
paymos_deposit_network('SUI').
paymos_deposit_network('PLASMA').

%!  paymos_deposit_networks(-Networks:list(atom)) is det.
%
%   Returns all 13 supported mainnet deposit networks.

paymos_deposit_networks([
    'TRC20', 'ERC20', 'BEP20', 'POLYGON', 'ARBITRUM', 'OPTIMISM',
    'BASE', 'TON', 'AVAX', 'SOL', 'NEAR', 'SUI', 'PLASMA'
]).

%!  paymos_withdrawal_network(?Network:atom) is nondet.
%
%   True when Network is one of the 11 mainnet networks supported for
%   Paymos withdrawals (`NEAR` and `SUI` are deposit-only).

paymos_withdrawal_network('TRC20').
paymos_withdrawal_network('ERC20').
paymos_withdrawal_network('BEP20').
paymos_withdrawal_network('POLYGON').
paymos_withdrawal_network('ARBITRUM').
paymos_withdrawal_network('OPTIMISM').
paymos_withdrawal_network('BASE').
paymos_withdrawal_network('TON').
paymos_withdrawal_network('AVAX').
paymos_withdrawal_network('SOL').
paymos_withdrawal_network('PLASMA').

%!  paymos_withdrawal_networks(-Networks:list(atom)) is det.
%
%   Returns all 11 supported mainnet withdrawal networks.

paymos_withdrawal_networks([
    'TRC20', 'ERC20', 'BEP20', 'POLYGON', 'ARBITRUM', 'OPTIMISM',
    'BASE', 'TON', 'AVAX', 'SOL', 'PLASMA'
]).

%!  paymos_deposit_only_network(?Network:atom) is nondet.
%
%   True when Network accepts deposits only and cannot be withdrawn to
%   (`NEAR` and `SUI`).

paymos_deposit_only_network('NEAR').
paymos_deposit_only_network('SUI').

%!  paymos_deposit_only_networks(-Networks:list(atom)) is det.
%
%   Returns the deposit-only mainnet networks (`['NEAR', 'SUI']`).

paymos_deposit_only_networks(['NEAR', 'SUI']).

%!  paymos_invoice_status(?Status:atom) is nondet.
%
%   True when Status is one of the 9 canonical Paymos `InvoiceStatus` values.

paymos_invoice_status('awaiting_client').
paymos_invoice_status('awaiting_payment').
paymos_invoice_status('confirming').
paymos_invoice_status('underpaid_waiting').
paymos_invoice_status('paid').
paymos_invoice_status('paid_over').
paymos_invoice_status('underpaid').
paymos_invoice_status('expired').
paymos_invoice_status('cancelled').

%!  paymos_invoice_statuses(-Statuses:list(atom)) is det.
%
%   Returns all 9 canonical Paymos `InvoiceStatus` values.

paymos_invoice_statuses([
    'awaiting_client',
    'awaiting_payment',
    'confirming',
    'underpaid_waiting',
    'paid',
    'paid_over',
    'underpaid',
    'expired',
    'cancelled'
]).

%!  paymos_webhook_event(?EventType:atom) is nondet.
%
%   True when EventType is one of the 18 canonical Paymos webhook event types:
%   9 invoice events, 6 withdrawal events (also emitted for refunds with
%   `data.type = "refund"`), and 3 Payment Channel deposit events.

paymos_webhook_event('invoice.awaiting_payment').
paymos_webhook_event('invoice.confirming').
paymos_webhook_event('invoice.underpaid_waiting').
paymos_webhook_event('invoice.paid').
paymos_webhook_event('invoice.paid_over').
paymos_webhook_event('invoice.underpaid').
paymos_webhook_event('invoice.expired').
paymos_webhook_event('invoice.cancelled').
paymos_webhook_event('invoice.paid_late').
paymos_webhook_event('withdrawal.created').
paymos_webhook_event('withdrawal.processing').
paymos_webhook_event('withdrawal.completed').
paymos_webhook_event('withdrawal.failed').
paymos_webhook_event('withdrawal.cancelled').
paymos_webhook_event('withdrawal.completion_rewound').
paymos_webhook_event('payment_channel.deposit.confirming').
paymos_webhook_event('payment_channel.deposit.reorged').
paymos_webhook_event('payment_channel.deposit.confirmed').

%!  paymos_webhook_events(-EventTypes:list(atom)) is det.
%
%   Returns all 18 canonical Paymos webhook event types.

paymos_webhook_events([
    'invoice.awaiting_payment',
    'invoice.confirming',
    'invoice.underpaid_waiting',
    'invoice.paid',
    'invoice.paid_over',
    'invoice.underpaid',
    'invoice.expired',
    'invoice.cancelled',
    'invoice.paid_late',
    'withdrawal.created',
    'withdrawal.processing',
    'withdrawal.completed',
    'withdrawal.failed',
    'withdrawal.cancelled',
    'withdrawal.completion_rewound',
    'payment_channel.deposit.confirming',
    'payment_channel.deposit.reorged',
    'payment_channel.deposit.confirmed'
]).

%!  paymos_fiat_currency(?Code:atom, ?MinorUnits:integer) is nondet.
%
%   Maps each of the 45 supported ISO 4217 fiat invoice-pricing currencies
%   to its exact minor-unit decimal precision:
%     * 0 decimals (4): `JPY`, `KRW`, `VND`, `CLP`
%     * 3 decimals (2): `BHD`, `KWD`
%     * 2 decimals (39): all remaining supported ISO 4217 currencies

% Zero-decimal currencies (4)
paymos_fiat_currency('JPY', 0).
paymos_fiat_currency('KRW', 0).
paymos_fiat_currency('VND', 0).
paymos_fiat_currency('CLP', 0).

% Three-decimal currencies (2)
paymos_fiat_currency('BHD', 3).
paymos_fiat_currency('KWD', 3).

% Two-decimal currencies (39)
paymos_fiat_currency('USD', 2).
paymos_fiat_currency('EUR', 2).
paymos_fiat_currency('GBP', 2).
paymos_fiat_currency('CHF', 2).
paymos_fiat_currency('CAD', 2).
paymos_fiat_currency('AUD', 2).
paymos_fiat_currency('NZD', 2).
paymos_fiat_currency('PLN', 2).
paymos_fiat_currency('CZK', 2).
paymos_fiat_currency('DKK', 2).
paymos_fiat_currency('SEK', 2).
paymos_fiat_currency('NOK', 2).
paymos_fiat_currency('HUF', 2).
paymos_fiat_currency('RUB', 2).
paymos_fiat_currency('UAH', 2).
paymos_fiat_currency('GEL', 2).
paymos_fiat_currency('CNY', 2).
paymos_fiat_currency('HKD', 2).
paymos_fiat_currency('INR', 2).
paymos_fiat_currency('IDR', 2).
paymos_fiat_currency('MYR', 2).
paymos_fiat_currency('PHP', 2).
paymos_fiat_currency('THB', 2).
paymos_fiat_currency('PKR', 2).
paymos_fiat_currency('SGD', 2).
paymos_fiat_currency('BRL', 2).
paymos_fiat_currency('MXN', 2).
paymos_fiat_currency('ARS', 2).
paymos_fiat_currency('TRY', 2).
paymos_fiat_currency('AED', 2).
paymos_fiat_currency('ILS', 2).
paymos_fiat_currency('NGN', 2).
paymos_fiat_currency('ZAR', 2).
paymos_fiat_currency('BDT', 2).
paymos_fiat_currency('BMD', 2).
paymos_fiat_currency('LKR', 2).
paymos_fiat_currency('MMK', 2).
paymos_fiat_currency('SAR', 2).
paymos_fiat_currency('TWD', 2).

%!  paymos_fiat_currencies(-Codes:list(atom)) is det.
%
%   Returns all 45 supported ISO 4217 fiat currency codes.

paymos_fiat_currencies([
    'JPY', 'KRW', 'VND', 'CLP',
    'BHD', 'KWD',
    'USD', 'EUR', 'GBP', 'CHF', 'CAD', 'AUD', 'NZD',
    'PLN', 'CZK', 'DKK', 'SEK', 'NOK', 'HUF',
    'RUB', 'UAH', 'GEL',
    'CNY', 'HKD', 'INR', 'IDR', 'MYR', 'PHP', 'THB', 'PKR', 'SGD',
    'BRL', 'MXN', 'ARS',
    'TRY', 'AED', 'ILS', 'NGN', 'ZAR',
    'BDT', 'BMD', 'LKR', 'MMK', 'SAR', 'TWD'
]).

%!  paymos_http_error_category(?Status:integer, ?Category:atom) is nondet.
%
%   Maps canonical Paymos HTTP error statuses to SDK conformance categories.

paymos_http_error_category(400, validation).
paymos_http_error_category(401, authentication).
paymos_http_error_category(403, permission).
paymos_http_error_category(404, not_found).
paymos_http_error_category(409, conflict).
paymos_http_error_category(410, gone).
paymos_http_error_category(429, rate_limit).
paymos_http_error_category(500, server).
paymos_http_error_category(503, unavailable).
