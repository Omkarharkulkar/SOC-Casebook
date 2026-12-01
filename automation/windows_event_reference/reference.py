import argparse


EVENTS = {
    4624: {
        "name": "Successful Logon",
        "description": "A user account successfully logged on.",
        "investigation": "Review the account, source address, logon type, and timestamp."
    },
    4625: {
        "name": "Failed Logon",
        "description": "A logon attempt failed.",
        "investigation": "Review the account, source address, failure reason, and frequency."
    },
    4634: {
        "name": "Account Logoff",
        "description": "An account logged off.",
        "investigation": "Correlate with nearby logon and session activity."
    },
    4648: {
        "name": "Explicit Credentials Used",
        "description": "A process attempted to log on using explicitly supplied credentials.",
        "investigation": "Review the account, process, target server, and initiating user."
    },
    4672: {
        "name": "Special Privileges Assigned",
        "description": "Special privileges were assigned to a new logon.",
        "investigation": "Check the account and determine whether privileged access was expected."
    },
    4688: {
        "name": "Process Creation",
        "description": "A new process was created.",
        "investigation": "Review the process name, creator account, parent process, and command line if available."
    },
    4697: {
        "name": "Service Installed",
        "description": "A service was installed on the system.",
        "investigation": "Review the service name, service executable path, and installing account."
    },
    4720: {
        "name": "User Account Created",
        "description": "A user account was created.",
        "investigation": "Verify the account creation request and the account that performed the action."
    },
    4728: {
        "name": "Member Added to Global Security Group",
        "description": "A member was added to a security-enabled global group.",
        "investigation": "Review the group, added account, and account responsible for the change."
    },
    4732: {
        "name": "Member Added to Local Security Group",
        "description": "A member was added to a security-enabled local group.",
        "investigation": "Review group membership changes and confirm authorization."
    },
    4740: {
        "name": "Account Locked Out",
        "description": "A user account was locked out.",
        "investigation": "Review the account, caller computer, and surrounding authentication failures."
    },
    1102: {
        "name": "Audit Log Cleared",
        "description": "The Windows Security audit log was cleared.",
        "investigation": "Determine whether the action was authorized and review surrounding activity."
    }
}


def lookup_event(event_id):
    if not isinstance(event_id, int):
        raise ValueError("Event ID must be an integer")

    return EVENTS.get(event_id)


def search_events(keyword):
    if not isinstance(keyword, str) or not keyword.strip():
        raise ValueError("Search keyword must be a non-empty string")

    keyword = keyword.casefold()

    return {
        event_id: details
        for event_id, details in EVENTS.items()
        if keyword in details["name"].casefold()
        or keyword in details["description"].casefold()
        or keyword in details["investigation"].casefold()
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Search a local Windows Security Event ID reference."
    )
    parser.add_argument("event_id", nargs="?", type=int)
    parser.add_argument("--search", help="Search event names and descriptions")
    args = parser.parse_args(argv)

    if args.search:
        results = search_events(args.search)

        if not results:
            print("No matching events found.")
            return 1

        for event_id, details in results.items():
            print(f"\nEvent ID: {event_id}")
            print(f"Name: {details['name']}")
            print(f"Description: {details['description']}")
            print(f"SOC investigation: {details['investigation']}")

        return 0

    if args.event_id is None:
        parser.error("Provide an event ID or use --search")

    result = lookup_event(args.event_id)

    if result is None:
        print(f"Event ID {args.event_id} is not in the local reference.")
        return 1

    print(f"Event ID: {args.event_id}")
    print(f"Name: {result['name']}")
    print(f"Description: {result['description']}")
    print(f"SOC investigation: {result['investigation']}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
