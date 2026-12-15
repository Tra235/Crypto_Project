import argparse
import getpass
import hmac
import os
import sys

from cryptography.exceptions import InvalidTag

from pwmanager import vault
from pwmanager.generator import generate_password

DEFAULT_VAULT = "my.vault"
MIN_MASTER_LENGTH = 8


def prompt_new_master() -> str:
    """Ask for a new master password twice (input is hidden)."""
    pw1 = getpass.getpass("Choose a master password: ")
    if len(pw1) < MIN_MASTER_LENGTH:
        sys.exit(f"Master password must be at least {MIN_MASTER_LENGTH} characters.")
    pw2 = getpass.getpass("Confirm master password: ")
    if not hmac.compare_digest(pw1.encode("utf-8"), pw2.encode("utf-8")):
        sys.exit("Passwords do not match.")
    return pw1


def open_vault(path):
    """Ask for the master password and unlock the vault."""
    if not os.path.exists(path):
        sys.exit(f"No vault found at '{path}'. Run 'init' first.")
    password = getpass.getpass("Master password: ")
    try:
        return vault.unlock_vault(path, password)
    except InvalidTag:
        # One message for both cases, so we don't reveal which one it was
        sys.exit("Unlock failed: wrong master password or the vault file was modified.")


def find_entries(entries, site, username=None):
    matches = [e for e in entries if e["site"].lower() == site.lower()]
    if username is not None:
        matches = [e for e in matches if e["username"] == username]
    return matches


def cmd_init(args):
    password = prompt_new_master()
    try:
        vault.create_vault(args.vault, password)
    except FileExistsError:
        sys.exit(f"A vault already exists at '{args.vault}'.")
    print(f"Vault created: {args.vault}")


def cmd_add(args):
    vault_key, entries = open_vault(args.vault)
    if find_entries(entries, args.site, args.username):
        sys.exit("An entry for this site and username already exists.")

    if args.generate:
        password = generate_password(args.length)
        print(f"Generated password: {password}")
    else:
        password = getpass.getpass("Password for this entry: ")

    entries.append({
        "site": args.site,
        "username": args.username,
        "password": password,
        "notes": args.notes,
    })
    vault.save_entries(args.vault, vault_key, entries)
    print("Entry added.")


def cmd_get(args):
    _, entries = open_vault(args.vault)
    matches = find_entries(entries, args.site)
    if not matches:
        sys.exit("No entry found.")
    for e in matches:
        print(f"Site:     {e['site']}")
        print(f"Username: {e['username']}")
        print(f"Password: {e['password']}")
        if e["notes"]:
            print(f"Notes:    {e['notes']}")
        print()


def cmd_list(args):
    _, entries = open_vault(args.vault)
    if not entries:
        print("The vault is empty.")
        return
    for e in sorted(entries, key=lambda x: x["site"].lower()):
        print(f"{e['site']}  ({e['username'] or 'no username'})")


def cmd_delete(args):
    vault_key, entries = open_vault(args.vault)
    matches = find_entries(entries, args.site, args.username)
    if not matches:
        sys.exit("No entry found.")
    if len(matches) > 1:
        sys.exit("Several entries match. Add --username to choose one.")
    answer = input(f"Delete '{matches[0]['site']}' ({matches[0]['username']})? [y/N] ")
    if answer.strip().lower() != "y":
        print("Cancelled.")
        return
    entries.remove(matches[0])
    vault.save_entries(args.vault, vault_key, entries)
    print("Entry deleted.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pwmanager", description="Encrypted password manager")
    parser.add_argument("--vault", default=DEFAULT_VAULT, help=f"vault file (default: {DEFAULT_VAULT})")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="create a new vault").set_defaults(func=cmd_init)

    p = sub.add_parser("add", help="add an entry")
    p.add_argument("site")
    p.add_argument("-u", "--username", default="")
    p.add_argument("-n", "--notes", default="")
    p.add_argument("-g", "--generate", action="store_true", help="generate a random password")
    p.add_argument("-l", "--length", type=int, default=20, help="generated password length")
    p.set_defaults(func=cmd_add)

    p = sub.add_parser("get", help="show an entry")
    p.add_argument("site")
    p.set_defaults(func=cmd_get)

    sub.add_parser("list", help="list all entries").set_defaults(func=cmd_list)

    p = sub.add_parser("delete", help="delete an entry")
    p.add_argument("site")
    p.add_argument("-u", "--username", default=None)
    p.set_defaults(func=cmd_delete)
    sub.add_parser("passwd", help="change the master password").set_defaults(func=cmd_passwd)
    return parser


def main():
    args = build_parser().parse_args()
    args.func(args)

def cmd_passwd(args):
    if not os.path.exists(args.vault):
        sys.exit(f"No vault found at '{args.vault}'. Run 'init' first.")
    old = getpass.getpass("Current master password: ")
    new = prompt_new_master()
    try:
        vault.change_master_password(args.vault, old, new)
    except InvalidTag:
        sys.exit("Unlock failed: wrong master password or the vault file was modified.")
    print("Master password changed.")