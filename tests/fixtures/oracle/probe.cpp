extern "C" long sink(long);
template <long N> long increment(long x) { return x + N; }
extern "C" long probe(long x) { return sink(increment<1>(x)); }
