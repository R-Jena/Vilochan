#include <stdio.h>

static int g_tests_run    = 0;
static int g_tests_failed = 0;
static int g_cur_failed   = 0;

void vlc_test_fail_msg(const char *file, int line, const char *expr) {
    fprintf(stderr, "  FAIL %s:%d: %s\n", file, line, expr);
    g_cur_failed = 1;
}

void vlc_test_run_case(const char *name, void (*fn)(void)) {
    g_tests_run += 1;
    g_cur_failed = 0;
    fn();
    if (g_cur_failed != 0) {
        g_tests_failed += 1;
        fprintf(stderr, "[FAIL] %s\n", name);
    } else {
        printf("[PASS] %s\n", name);
    }
}

void vlc_run_pcap_reader_tests(void);
void vlc_run_detector_tests(void);

int main(void) {
    vlc_run_pcap_reader_tests();
    vlc_run_detector_tests();

    printf("\nUnit summary: %d run, %d failed\n", g_tests_run, g_tests_failed);
    return (g_tests_failed == 0) ? 0 : 1;
}
