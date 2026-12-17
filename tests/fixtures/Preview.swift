import Foundation
@objc protocol PageRendering: AnyObject {
    @objc(renderPage:) func renderPage(_ number: Int) -> Int
}
final class ThumbnailRenderer: NSObject, PageRendering {
    @inline(never) @objc dynamic func renderPage(_ number: Int) -> Int {
        print("ThumbnailRenderer.renderPage")
        return number &* 64
    }
}
final class PosterRenderer: NSObject, PageRendering {
    @inline(never) @objc dynamic func renderPage(_ number: Int) -> Int {
        print("PosterRenderer.renderPage")
        return number &* 512
    }
}
@inline(never) func preview(_ renderer: PageRendering, _ page: Int) -> Int {
    renderer.renderPage(page) &+ 1
}
let renderer: PageRendering = CommandLine.arguments.contains("--poster")
    ? PosterRenderer() : ThumbnailRenderer()
print(preview(renderer, 3))
