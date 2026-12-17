protocol Rendering {
    func render(_ n: Int) -> Int
}

protocol Captioning: Rendering {
    func caption(_ n: Int) -> Int
}

protocol Scaling<Input> {
    associatedtype Input
    func scale(_ n: Input) -> Int
}

struct Preview: Captioning, Scaling {
    let factor: Int
    func render(_ n: Int) -> Int { n &* factor }
    func caption(_ n: Int) -> Int { n &+ factor }
    func scale(_ n: Int) -> Int { n &* factor &+ 3 }
}

struct Poster: Rendering {
    let margin: Int
    func render(_ n: Int) -> Int { n &+ margin }
}

struct Unrelated: Rendering {
    let color: Int
    func render(_ n: Int) -> Int { n ^ color }
}

@inline(never) func viaRendering(_ page: any Rendering, _ n: Int) -> Int {
    page.render(n) &+ 1
}

@inline(never) func viaOther(_ page: any Rendering, _ n: Int) -> Int {
    page.render(n) &+ 2
}

@inline(never) func viaInherited(_ page: any Captioning, _ n: Int) -> Int {
    page.caption(n) &+ 3
}

@inline(never) func viaGeneric<T: Rendering>(_ page: T, _ n: Int) -> Int {
    page.render(n) &+ 4
}

@inline(never) func viaAssociated(_ page: any Scaling<Int>, _ n: Int) -> Int {
    page.scale(n) &+ 5
}

@inline(never) func makeNested(_ offset: Int) -> (Int) -> (Int) -> Int {
    { factor in { n in n &* factor &+ offset } }
}

@inline(never) func viaNested(_ make: @escaping (Int) -> (Int) -> Int, _ n: Int) -> Int {
    let apply = make(n)
    return apply(n) &+ 6
}
