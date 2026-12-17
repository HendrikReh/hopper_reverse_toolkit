// Keep these decisions separate from the dispatch wrappers during optimization.
let rush = CommandLine.arguments.contains("--rush")
let coupon: Int? = CommandLine.arguments.contains("--coupon") ? 6 : nil
var quote = chooseQuote(rush)
let total = quoteTotal(&quote)
let pricing: any Pricing = rush
    ? Express(price: quote.price, extraUnits: 2)
    : Standard(price: quote.price, fee: quote.fee)
let courier: Courier = rush ? PriorityCourier(quote.fee, 4) : Courier(quote.fee)
print(total, viaPricing(pricing, quote.units), viaCourier(courier, quote.units))

let adjustment = makeAdjustment(quote.fee)
print(viaCapture({ [price = quote.price] in $0 &+ price &* 2 }, quote.units),
      viaEscaping(adjustment, quote.units))

let value = couponValue(coupon)
let discount: Discount = value > 0 ? .amount(value) : .none
print(value, applyDiscount(discount, total))

let (zone, lane) = band(quote.units)
print(invoice(), zone, lane)

var ledger = Ledger(units: quote.units, price: quote.price, fee: quote.fee)
print(ledger_net(&ledger), run_callback(&ledger, rush ? 1 : 0))
