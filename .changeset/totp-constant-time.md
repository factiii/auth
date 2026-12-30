---
"@factiii/auth": patch
---

`verifyTotp` compares codes in constant time. It used `===` and returned at the first matching time step, so how long a check took could depend on the code. It now compares every step with `crypto.timingSafeEqual` and has no early return. Results are unchanged: the same codes are accepted and rejected.
