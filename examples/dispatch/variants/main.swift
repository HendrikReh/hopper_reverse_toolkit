// Keep these callers separate so the wrappers retain their indirect calls at -O.
let large = CommandLine.arguments.contains("--poster")
let preview = Preview(factor: 7)
let page: any Rendering = large ? Poster(margin: 12) : preview
print(viaRendering(page, 3))
print(viaOther(Unrelated(color: 20), 5))
print(viaInherited(preview, 7), viaGeneric(preview, 9), viaAssociated(preview, 11))
print(viaNested(makeNested(large ? 5 : 6), 13), run_multiple(15))
