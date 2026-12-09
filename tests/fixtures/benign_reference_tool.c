/*
 * Inert synthetic PE fixture used only for static regression tests.
 * It performs no file, network, process, registry, or security-policy actions.
 * Its embedded strings model references that legitimate backup/integration
 * software may contain. Never use this fixture as a runtime sample.
 */
volatile const char benign_reference_markers[] =
    "Login Data\0"
    "discord.com/api/webhooks/\0"
    "Software\\Microsoft\\Windows\\CurrentVersion\\Run\0"
    "C:\\Users\\Test\\AppData\\Local\\Product\\app.exe\0";

int main(void) {
    return benign_reference_markers[0] == '\0';
}
