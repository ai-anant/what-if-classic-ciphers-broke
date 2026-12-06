# Enable GitHub Actions

These two workflows are ready to move. The automation token that maintains this repository cannot
write to `.github/workflows`, so they wait here for a human push.

```bash
echo '{"build_type":"workflow"}' | gh api -X PUT repos/ai-anant/what-if-classic-ciphers-broke/pages --input - \
  && mkdir -p .github/workflows && mv ci/workflows/*.yml .github/workflows/ \
  && git add -A && git commit -m "ci: enable Actions for the site and the CA refresh" \
  && git push && gh workflow run pages.yml
```

What each part does. The first line switches Pages from the branch deploy to GitHub Actions, which
has to happen before the workflow runs or the deploy job fails with no steps and no log. The move
puts the files where Actions can see them. The push does not itself trigger a build, because the
commit only touches `.github` and the workflow's path filter does not include it, so the last
command dispatches the site build by hand.

If you prefer the UI, Settings then Pages then Source: GitHub Actions, then run the same `mv`,
commit and push.

Both files pin every action to a commit SHA: checkout v7.0.1, setup-python v7.1.0,
configure-pages v6.0.0, upload-pages-artifact v5.0.0, deploy-pages v5.0.1, upload-artifact v7.0.2.

After the first run, the `gh-pages` branch is no longer used. Delete it when convenient.
