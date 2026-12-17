struct Quote {
    let units: Int
    let price: Int
    let fee: Int
}

@inline(never) func chooseQuote(_ rush: Bool) -> Quote {
    rush ? Quote(units: 5, price: 8, fee: 9) : Quote(units: 3, price: 4, fee: 2)
}

// Pass by address to keep all three field loads visible at -O.
@inline(never) func quoteTotal(_ quote: UnsafePointer<Quote>) -> Int {
    quote.pointee.units &* quote.pointee.price &+ quote.pointee.fee
}

protocol Pricing {
    func total(_ units: Int) -> Int
}

struct Standard: Pricing {
    let price: Int
    let fee: Int
    func total(_ units: Int) -> Int { units &* price &+ fee }
}

struct Express: Pricing {
    let price: Int
    let extraUnits: Int
    func total(_ units: Int) -> Int { (units &+ extraUnits) &* price }
}

@inline(never) func viaPricing(_ pricing: any Pricing, _ units: Int) -> Int {
    pricing.total(units) &+ 1
}

class Courier {
    let fee: Int
    init(_ fee: Int) { self.fee = fee }
    func charge(_ units: Int) -> Int { units &+ fee }
}

final class PriorityCourier: Courier {
    let surcharge: Int
    init(_ fee: Int, _ surcharge: Int) {
        self.surcharge = surcharge
        super.init(fee)
    }
    override func charge(_ units: Int) -> Int { units &+ fee &+ surcharge }
}

@inline(never) func viaCourier(_ courier: Courier, _ units: Int) -> Int {
    courier.charge(units) &+ 1
}

@inline(never) func viaCapture(_ adjust: (Int) -> Int, _ units: Int) -> Int {
    adjust(units) &+ 1
}

@inline(never) func makeAdjustment(_ fee: Int) -> (Int) -> Int {
    { [fee] in $0 &* 2 &+ fee }
}

@inline(never) func viaEscaping(_ adjust: @escaping (Int) -> Int, _ units: Int) -> Int {
    adjust(units) &+ 2
}

enum Discount {
    case amount(Int)
    case none
}

@inline(never) func couponValue(_ coupon: Int?) -> Int { coupon ?? 0 }

@inline(never) func applyDiscount(_ discount: Discount, _ total: Int) -> Int {
    switch discount {
    case .amount(let value): return total &- value
    case .none: return total
    }
}

@inline(never) func rate(_ units: Int) -> Int { units &* 8 }
@inline(never) func subtotal(_ units: Int) -> Int { rate(units) &+ 3 }
@inline(never) func invoice() -> Int { subtotal(5) &+ 2 }

@inline(never) func band(_ units: Int) -> (Int, Int) {
    subtotal(units) >= 32 ? (7, 9) : (2, 3)
}
