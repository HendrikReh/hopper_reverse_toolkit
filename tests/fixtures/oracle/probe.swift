@_silgen_name("sink") func sink(_ x: Int) -> Int
@_cdecl("probe") public func probe(_ x: Int) -> Int { sink(x &+ 1) }
