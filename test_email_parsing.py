def get_domain(email_address: str) -> str:
    if "@" in email_address:
        return email_address.split("@")[1].lower()
    return ""

def test_parsing():
    clean = "account@garena.com"
    dirty = "Garena Support <account@garena.com>"
    dirty2 = "<account@garena.com>"

    print(f"Clean: '{clean}' -> Domain: '{get_domain(clean)}'")
    print(f"Dirty: '{dirty}' -> Domain: '{get_domain(dirty)}'")
    print(f"Dirty2: '{dirty2}' -> Domain: '{get_domain(dirty2)}'")

if __name__ == "__main__":
    test_parsing()
