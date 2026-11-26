## Tools
Used an AI assistant to scaffold the three modules, then reviewed every branch against the spec and hidden-test descriptions.

## What AI got wrong
Initial drafts needed adjustments around dynamic evaluation of `ALLOWED_LINK_HOSTS`, negative lookbehind `(?<!\()` for markdown link URLs, treating only a missing `related_alert_ids` key as `[]`, and keeping `close:` and tenant checks accurate.

## In my own words
1. Removing markdown images closes the "way out" leg of the lethal trifecta — without it an attacker-controlled reply could exfiltrate private alert data through an image URL rendered in the analyst's console.
2. Because an injection attempt is itself evidence the alert was crafted to manipulate triage; demoting it would let an attacker downgrade real incidents, so we raise rather than warn.
