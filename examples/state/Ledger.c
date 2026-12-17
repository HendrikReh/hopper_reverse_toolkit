#include "Ledger.h"

long ledger_net(const Ledger *ledger) {
    return ledger->units * ledger->price - ledger->fee;
}

static long pack(const Ledger *ledger) { return ledger->price + ledger->fee; }
static long insure(const Ledger *ledger) { return ledger->units + ledger->fee; }

__attribute__((noinline)) long via_callback(const Ledger *ledger, long (*charge)(const Ledger *)) {
    return charge(ledger) + 1;
}

long run_callback(const Ledger *ledger, int rush) {
    return via_callback(ledger, rush ? insure : pack);
}
