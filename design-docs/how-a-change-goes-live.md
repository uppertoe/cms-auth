---
title: How a change goes live
summary: The path of an edit from the content editor's save button to the published site.
weight: 4
lastmod: 2026-12-05
---

Sites made from the [static site template](../site-template/_index.md)
publish an edit as soon as it is saved. The content editor has no drafts or
review step, and each save is a commit straight to the site's main branch.

1. **The save.** The editor saves a page in the content editor at `/admin`.
   The content editor sends the change to the broker with the editor's
   session token.
2. **The broker.** The broker checks the token and the repository, puts the
   editor's name on the commit, and passes the change to GitHub with the
   App's token, as [What it may do on GitHub](what-it-may-do-on-github.md)
   describes.
3. **GitHub.** GitHub records the commit on the site's main branch and sends
   a signed notice of the push to the server's site builder.
4. **The site builder.** The [site builder](../orchestrator/_index.md) fetches
   the new commit, builds the site with Hugo and swaps the new version in
   whole. A failed build leaves the live site as it was.

The broker plays no part after step 2. It does not know whether a build
succeeded; the site builder's status page records that.

An edit made in the content editor is an ordinary commit, so it can be
reviewed, compared and reverted on GitHub like any other change.
