// Keep these callers in a separate compilation unit so the dispatches are visible at -O.
let large = CommandLine.arguments.contains("--poster")
let renderer: any Rendering = large ? Poster(margin: 12) : Thumbnail(scale: 64)
let printer: any Messaging = large ? LargePrinter() : SmallPrinter()
let canvas: Renderer = large ? BorderRenderer(10) : Renderer(5)
let page = pageNumber(large ? .number(7) : .cover)
print(viaProtocol(renderer, 3), viaMessage(printer, 3), viaClass(canvas, 3))
print(viaClosure({ [page] in $0 &+ page }, 3), firstPage(), lastPage(), repeated(page))
print(run_callback(3), run_virtual(3))
