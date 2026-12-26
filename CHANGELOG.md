# Changelog

## 0.2.0

- Signatures cover every field, including metadata and ttl, in a length-prefixed form with sorted keys. Signatures made by 0.1 no longer verify.
- A genuine message verifies again after a JSON round trip.
- Subscribing twice no longer delivers twice.
- A closed session takes no messages; `add_message` returns `false`.
- `register_agent` returns the card it replaced.
- The documentation no longer claims to implement the A2A protocol. Licence field now matches the MIT LICENSE file.
