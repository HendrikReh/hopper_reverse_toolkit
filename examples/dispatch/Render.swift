import Foundation

protocol Rendering {
    func render(_ n: Int) -> Int
}

struct Thumbnail: Rendering {
    let scale: Int
    func render(_ n: Int) -> Int { n &* scale }
}

struct Poster: Rendering {
    let margin: Int
    func render(_ n: Int) -> Int { n &* 512 &+ margin }
}

enum Page {
    case number(Int)
    case cover
}

class Renderer {
    let offset: Int
    init(_ offset: Int) { self.offset = offset }
    func draw(_ n: Int) -> Int { n &+ offset }
}

final class BorderRenderer: Renderer {
    override func draw(_ n: Int) -> Int { n &+ offset &+ 2 }
}

@objc protocol Messaging: AnyObject {
    @objc(renderPage:) func renderPage(_ n: Int) -> Int
}

final class SmallPrinter: NSObject, Messaging {
    @objc dynamic func renderPage(_ n: Int) -> Int { n &* 64 }
}

final class LargePrinter: NSObject, Messaging {
    @objc dynamic func renderPage(_ n: Int) -> Int { n &* 512 }
}

@inline(never) func viaProtocol(_ renderer: any Rendering, _ n: Int) -> Int {
    renderer.render(n) &+ 1
}

@inline(never) func viaClass(_ renderer: Renderer, _ n: Int) -> Int {
    renderer.draw(n) &+ 1
}

@inline(never) func viaMessage(_ printer: any Messaging, _ n: Int) -> Int {
    printer.renderPage(n) &+ 1
}

@inline(never) func viaClosure(_ body: (Int) -> Int, _ n: Int) -> Int {
    body(n) &+ 1
}

@inline(never) func pageNumber(_ page: Page) -> Int {
    switch page {
    case .number(let n): return n
    case .cover: return 1
    }
}

@inline(never) func scalePage(_ n: Int) -> Int { n &* 8 }

@inline(never) func viaDirect(_ n: Int) -> Int {
    scalePage(n) &+ 1
}

@inline(never) func firstPage() -> Int { viaDirect(3) &+ 2 }
@inline(never) func lastPage() -> Int { viaDirect(7) &+ 4 }

@inline(never) func repeated(_ count: Int) -> Int {
    var total = 0
    for _ in 0..<count {
        total = scalePage(total) &+ 1
    }
    return total
}
