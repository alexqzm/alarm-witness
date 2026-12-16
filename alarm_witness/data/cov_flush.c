/* Сброс профиля покрытия при аварийном завершении.
 * Профиль clang записывается при нормальном выходе; если программа падает
 * (abort при двойном освобождении в glibc, SIGSEGV, SIGFPE), строки,
 * достигнутые только падающими входами, иначе считались бы недостигнутыми. */
#include <signal.h>
#include <string.h>
#include <unistd.h>

int __llvm_profile_write_file(void);

static void aw_flush(int sig) {
    __llvm_profile_write_file();
    signal(sig, SIG_DFL);
    raise(sig);
}

__attribute__((constructor)) static void aw_install(void) {
    int sigs[] = {SIGABRT, SIGSEGV, SIGFPE, SIGBUS, SIGILL};
    for (unsigned i = 0; i < sizeof sigs / sizeof sigs[0]; i++) signal(sigs[i], aw_flush);
}
