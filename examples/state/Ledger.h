typedef struct {
    long units;
    long price;
    long fee;
} Ledger;

long ledger_net(const Ledger *ledger);
long run_callback(const Ledger *ledger, int rush);
