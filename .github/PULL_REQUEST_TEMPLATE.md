## What

<!-- The behaviour after this lands. One paragraph. -->

## Why

<!-- What was wrong, for whom, and what it costs to leave alone. -->

## Risk

<!-- none / compat / security / credential — and what a reviewer should try to break. -->

## Verification record

<!--
Commands run, and what they printed. For credential changes: the head SHA, the merge onto current
main, the run, and the deliberate break.
-->

```
$ make check
```

## Test that fails without this

<!-- Name it, and paste what it printed with the old code put back. -->

## Not tried

<!-- The honest half. What was not run, and why. -->

## Rollback

<!-- Before the first real rotation this is `git revert`; after it, say what the operator must do. -->

## Closes

Closes #
