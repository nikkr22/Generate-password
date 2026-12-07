#pragma once
#include <string>
#include <vector>
#include <map>

namespace pwm {

struct Entry {
    std::string service;
    std::string username;
    std::string password;
};

class Vault {
public:
    explicit Vault(const std::string& path);

    void unlock(const std::string& master_password);
    void lock();

    bool is_unlocked() const { return unlocked_; }

    void add_entry(const Entry& e);
    bool remove_entry(const std::string& service);
    const Entry* find(const std::string& service) const;
    std::vector<std::string> list_services() const;

    void save();  // re-encrypt and write
    void change_master_password(const std::string& old_pw, const std::string& new_pw);

private:
    std::string path_;
    bool unlocked_ = false;
    std::string master_password_;  // kept only while unlocked; zeroed on lock
    std::vector<Entry> entries_;

    void load();
    std::string serialize() const;
    void deserialize(const std::string& data);
};

}  // namespace pwm