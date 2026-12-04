# State machine

Application decision state and provisioning state are separate. Application approval is not activation.

```text
DRAFT -> SUBMITTED -> UNDER_REVIEW -> ACTION_REQUIRED -> UNDER_REVIEW
                                  -> APPROVED -> ACTIVE (only after provisioning)
                                  -> REJECTED (terminal)
Provisioning: NOT_STARTED -> PROVISIONING -> ACTIVE
                                    -> PROVISIONING_FAILED -> PROVISIONING (admin retry/new cycle)
```

Only authorized review decisions transition application state. Provisioning worker verifies application remains approved and all activation preconditions hold. Rejection suppresses activation. Optional integration state does not gate activation. See API/model constraints before changing transitions.
