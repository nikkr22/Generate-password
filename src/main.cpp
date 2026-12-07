#include "password_generator.h"
#include "vault.h"
#include "secure_memory.h"

#include <iostream>
#include <sstream>
#include <string>
#include <limits>
#include <cstdlib>

using namespace pwm;

namespace {

void print_help() {
    std::cout << R"(
Secure Password Manager (system-programming oriented)
Commands:
  gen [len]              Generate a strong random password (default len=20)
  init <vault_file>      Create / open vault (will ask master password)
  add <service>          Add entry (asks username & generates or asks password)
  get <service>          Show entry
  list                   List services
  rm <service>           Remove entry
  save                   Save vault
  lock                   Lock vault (zero sensitive data)
  help                   This help
  quit / exit            Exit

Example session:
  ./pwm
  > gen 24
  > init myvault.dat
  > add github
  > list
  > get github
  > save
  > lock
)" << std::endl;
}

std::string read_line(const std::string& prompt, bool hide = false) {
    std::cout << prompt;
    std::string line;
    if (hide) {
        // Simple (not perfect) — for real CLI use termios to disable echo
        // Here we keep it simple for portability in the demo
        std::getline(std::cin, line);
    } else {
        std::getline(std::cin, line);
    }
    return line;
}

}  // namespace

int main(int /*argc*/, char** /*argv*/) {
    std::cout << "Secure Password Manager v1.0 (C++ / OpenSSL / CSPRNG)\n"
              << "Type 'help' for commands.\n";

    Vault* vault = nullptr;
    std::string vault_path;

    std::string line;
    while (true) {
        std::cout << "> ";
        if (!std::getline(std::cin, line)) break;
        if (line.empty()) continue;

        std::istringstream iss(line);
        std::string cmd;
        iss >> cmd;

        try {
            if (cmd == "help" || cmd == "?") {
                print_help();
            } else if (cmd == "quit" || cmd == "exit") {
                break;
            } else if (cmd == "gen") {
                size_t len = 20;
                iss >> len;
                GeneratorConfig cfg;
                cfg.length = len;
                std::string pwd = generate_password(cfg);
                double ent = estimate_entropy_bits(cfg);
                std::cout << "Password: " << pwd << "\n"
                          << "Estimated entropy: ~" << static_cast<int>(ent) << " bits\n";
                secure::secure_zero(pwd);
            } else if (cmd == "init") {
                iss >> vault_path;
                if (vault_path.empty()) {
                    std::cout << "Usage: init <vault_file>\n";
                    continue;
                }
                if (vault) {
                    vault->lock();
                    delete vault;
                }
                vault = new Vault(vault_path);
                std::string mp = read_line("Master password: ", true);
                vault->unlock(mp);
                secure::secure_zero(mp);
                std::cout << "Vault unlocked (or created empty).\n";
            } else if (cmd == "add") {
                if (!vault || !vault->is_unlocked()) {
                    std::cout << "Unlock a vault first (init)\n";
                    continue;
                }
                std::string service;
                iss >> service;
                if (service.empty()) {
                    std::cout << "Usage: add <service>\n";
                    continue;
                }
                std::string user = read_line("Username: ");
                std::string choice = read_line("Generate password? [Y/n]: ");
                std::string pwd;
                if (choice.empty() || choice[0] == 'Y' || choice[0] == 'y') {
                    GeneratorConfig cfg;
                    cfg.length = 20;
                    pwd = generate_password(cfg);
                    std::cout << "Generated: " << pwd << "\n";
                } else {
                    pwd = read_line("Password: ", true);
                }
                Entry e{service, user, pwd};
                vault->add_entry(e);
                secure::secure_zero(pwd);
                std::cout << "Added. Don't forget to 'save'.\n";
            } else if (cmd == "get") {
                if (!vault || !vault->is_unlocked()) {
                    std::cout << "Unlock a vault first\n";
                    continue;
                }
                std::string service;
                iss >> service;
                const Entry* e = vault->find(service);
                if (!e) {
                    std::cout << "Not found\n";
                } else {
                    std::cout << "Service : " << e->service << "\n"
                              << "Username: " << e->username << "\n"
                              << "Password: " << e->password << "\n";
                }
            } else if (cmd == "list") {
                if (!vault || !vault->is_unlocked()) {
                    std::cout << "Unlock a vault first\n";
                    continue;
                }
                auto names = vault->list_services();
                if (names.empty()) {
                    std::cout << "(empty)\n";
                } else {
                    for (const auto& n : names) std::cout << "  " << n << "\n";
                }
            } else if (cmd == "rm") {
                if (!vault || !vault->is_unlocked()) {
                    std::cout << "Unlock a vault first\n";
                    continue;
                }
                std::string service;
                iss >> service;
                if (vault->remove_entry(service)) {
                    std::cout << "Removed. Don't forget to 'save'.\n";
                } else {
                    std::cout << "Not found\n";
                }
            } else if (cmd == "save") {
                if (!vault || !vault->is_unlocked()) {
                    std::cout << "Unlock a vault first\n";
                    continue;
                }
                vault->save();
                std::cout << "Saved.\n";
            } else if (cmd == "lock") {
                if (vault) {
                    vault->lock();
                    std::cout << "Locked (sensitive memory zeroed).\n";
                }
            } else {
                std::cout << "Unknown command. Type 'help'.\n";
            }
        } catch (const std::exception& ex) {
            std::cerr << "Error: " << ex.what() << "\n";
        }
    }

    if (vault) {
        vault->lock();
        delete vault;
    }
    return 0;
}