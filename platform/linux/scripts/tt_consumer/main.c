#include <trusttunnel/trusttunnel.h>

#include <stdio.h>

static void on_state_changed(void *arg, int state) {
    (void)arg;
    (void)state;
}

int main(void) {
    /* The full C API surface must link, and a configuration that fails to parse
     * must fail gracefully - without any network access, capabilities or side
     * effects. */
    trusttunnel_t *vpn =
            trusttunnel_start_ex("@definitely not a TOML document@", false, on_state_changed, NULL, NULL, NULL);
    if (vpn != NULL) {
        trusttunnel_stop_ex(vpn);
        fprintf(stderr, "tt_consumer: unexpected success with an invalid config\n");
        return 1;
    }
    trusttunnel_stop_ex(NULL);
    return 0;
}
