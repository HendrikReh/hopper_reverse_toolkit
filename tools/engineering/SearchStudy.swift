import Foundation

/// Time the same evidence search and sidebar grouping that the app performs.
@main
struct SearchStudy {
    static func main() async throws {
        let data = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
        let snapshot = try JSONDecoder().decode(Snapshot.self, from: data)
        let query = CommandLine.arguments[2]
        let expected = Set(snapshot.reports.filter { $0.isObject }.map { $0.id })
        var samples = [Double]()
        for _ in 0..<6 {
            let start = ProcessInfo.processInfo.systemUptime
            let plan = try await snapshot.searchEvidence(query)
            let hits = snapshot.slices(matching: query, additional: plan.hits)
            samples.append(1000 * (ProcessInfo.processInfo.systemUptime - start))
            precondition(plan.missing.isEmpty)
            precondition(Set(hits.flatMap { $0.reports.map { $0.id } }) == expected)
        }
        print(String(decoding: try JSONEncoder().encode(samples), as: UTF8.self))
    }
}
