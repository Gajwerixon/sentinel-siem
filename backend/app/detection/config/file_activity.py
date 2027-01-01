# Protected files and allowed users for each operation

PROTECTED_FILES = {
    # User password hash
    "/etc/shadow": {
        "read": {"root"},
        "modify": {"root"}
    },
    # Informatio about users accounts
    "/etc/passwd": {
        "read": {"root"},
        "modify": {"root"}
    },
    # Sudo permissions configuration
    "/etc/sudoers": {
        "read": {"root"},
        "modify": {"root"}
    },
    # SSH server configuration
    "/etc/ssh/sshd_config": {
        "read": {"root"},
        "modify": {"root"}
    },
    # Root private keys
    "/root/.ssh/id_rsa": {
        "read": {"root"},
        "modify": {"root"}
    }
}