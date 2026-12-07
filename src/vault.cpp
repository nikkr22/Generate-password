#include "vault.h"
#include "crypto.h"
#include "secure_memory.h"

#include <fstream>
#include <sstream>
#include <stdexcept>
#include <algorithm>
#include <filesystem>

namespace pwm {

Vault::Vault(const std::string& path) : path_(path) {}

void Vault::unlock(const std::string& master_password) {
    if (unlocked_) {
        throw std::runtime_error("Already unlocked");
    }
    master_password_ = master_password;
    load();
    unlocked_ = true;
}

void Vault::lock() {
    if (!unlocked_) return;
    entries_.clear();
    secure::secure_zero(master_password_);
    unlocked_ = false;
}

void Vault::add_entry(const Entry& e) {
    if (!unlocked_) throw std::runtime_error("Vault is locked");
    // replace if exists
    auto it = std::find_if(entries_.begin(), entries_.end(),
                           [&](const Entry& x) { return x.service == e.service; });
    if (it != entries_.end()) {
        *it = e;
    } else {
        entries_.push_back(e);
    }
}

bool Vault::remove_entry(const std::string& service) {
    if (!unlocked_) throw std::runtime_error("Vault is locked");
    auto it = std::remove_if(entries_.begin(), entries_.end(),
                             [&](const Entry& x) { return x.service == service; });
    if (it == entries_.end()) return false;
    entries_.erase(it, entries_.end());
    return true;
}

const Entry* Vault::find(const std::string& service) const {
    if (!unlocked_) return nullptr;
    for (const auto& e : entries_) {
        if (e.service == service) return &e;
    }
    return nullptr;
}

std::vector<std::string> Vault::list_services() const {
    std::vector<std::string> names;
    if (!unlocked_) return names;
    for (const auto& e : entries_) {
        names.push_back(e.service);
    }
    std::sort(names.begin(), names.end());
    return names;
}

void Vault::save() {
    if (!unlocked_) throw std::runtime_error("Vault is locked");
    std::string plain = serialize();
    auto result = encrypt(plain, master_password_);
    secure::secure_zero(plain);

    // File format: salt || nonce||tag||ciphertext  (encrypt already puts nonce||tag||ct)
    // We prepend salt
    std::ofstream out(path_, std::ios::binary | std::ios::trunc);
    if (!out) throw std::runtime_error("Cannot write vault file");

    out.write(reinterpret_cast<const char*>(result.salt.data()), result.salt.size());
    out.write(reinterpret_cast<const char*>(result.ciphertext.data()), result.ciphertext.size());
    out.close();
}

void Vault::change_master_password(const std::string& old_pw, const std::string& new_pw) {
    if (!unlocked_ || old_pw != master_password_) {
        throw std::runtime_error("Wrong current master password");
    }
    master_password_ = new_pw;
    save();
}

void Vault::load() {
    entries_.clear();
    if (!std::filesystem::exists(path_)) {
        // empty new vault
        return;
    }

    std::ifstream in(path_, std::ios::binary);
    if (!in) throw std::runtime_error("Cannot open vault file");

    std::vector<unsigned char> blob((std::istreambuf_iterator<char>(in)),
                                    std::istreambuf_iterator<char>());
    in.close();

    if (blob.size() < 16) {
        throw std::runtime_error("Vault file corrupted or too small");
    }

    std::string plain = decrypt(blob, master_password_);
    deserialize(plain);
    secure::secure_zero(plain);
}

std::string Vault::serialize() const {
    // Very simple text format (for teaching). In real systems use structured binary / msgpack.
    // service\tusername\tpassword\n
    std::ostringstream oss;
    for (const auto& e : entries_) {
        // Escape tabs/newlines naively — enough for demo
        auto esc = [](const std::string& s) {
            std::string r = s;
            for (char& c : r) {
                if (c == '\t' || c == '\n' || c == '\r') c = '_';
            }
            return r;
        };
        oss << esc(e.service) << '\t' << esc(e.username) << '\t' << esc(e.password) << '\n';
    }
    return oss.str();
}

void Vault::deserialize(const std::string& data) {
    entries_.clear();
    std::istringstream iss(data);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.empty()) continue;
        size_t t1 = line.find('\t');
        size_t t2 = line.find('\t', t1 + 1);
        if (t1 == std::string::npos || t2 == std::string::npos) continue;
        Entry e;
        e.service = line.substr(0, t1);
        e.username = line.substr(t1 + 1, t2 - t1 - 1);
        e.password = line.substr(t2 + 1);
        entries_.push_back(std::move(e));
    }
}

}  // namespace pwm