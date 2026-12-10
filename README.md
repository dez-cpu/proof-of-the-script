# Proof of the script

This is the full script that receives a message, checks the key, and deletes it.

Removed from this file: the domain names, one reserved name, and the salt used to hash an IP. The password and the captcha secret are not in the script. They stay in the host settings.

Not changed: the delete. When the hour ends, the address, the key, and every message are removed. A message with no live address is removed too.
