---
title: What it may do on GitHub
summary: The shared GitHub App and its narrow token, the requests the broker forwards and refuses, and how each change is recorded in the editor's name.
weight: 2
lastmod: 2026-12-06
---

## The shared App

The broker acts on GitHub through one GitHub App, which is installed on each
site's repository and holds only permission to read and write the
repositories' contents. There is no bot user account and no personal access
token. The App's private key is kept in the server's encrypted settings and
never leaves the broker.

When the broker needs to reach a site's repository, it uses the private key
to ask GitHub for an installation token for that repository alone, limited to
contents even if the App were later given more. Each site therefore has its
own token, and a request for one site cannot carry a token that reaches
another. GitHub issues each token for about an hour, and the broker reuses it
until a minute before it expires.

## What the broker forwards

The broker forwards only the requests the content editor needs, and refuses
everything else.

| Request | What the broker does |
|---|---|
| A request the content editor makes, about a repository on the allowed list and in the editor's token | Forwards it to GitHub with that repository's token |
| A request about any other repository | Refuses it |
| A request for the signed-in user | Answers it itself with the editor's name and address, because an App's token has no user |
| A request for the editor's repository details | Forwards it, then adds the note that the editor may write, which the content editor looks for before it allows editing |
| A GraphQL query | Refuses it, because a query names its repository inside the request, where the broker does not check it |
| A path with a `.` or `..` segment | Refuses it, so that the repository the broker checks is the one GitHub acts on |
| Anything else, including another request about an allowed repository | Refuses it |

The requests the content editor makes were read from the source of its
GitHub connection, at the version the sites use. Within an allowed
repository, they read the branch, its folders, files and file history, store
new files, create a commit, and move the branch to that commit. Pull
requests, labels and the Contents API belong to features no site uses, such
as the editorial workflow, so the broker refuses them; a site that turns one
of those features on needs the broker's list widened first. The broker
cannot change a repository's settings, manage its collaborators, or touch any
repository outside the list.

## Changes in the editor's name

Every commit has an author and a committer. On each request that creates a
commit, the broker sets the author to
the signed-in editor and the committer to the App's bot. The broker takes the
editor's name and address from the signed session token, never from anything
the browser sends unsigned. The repository's history therefore shows who
made each change, and that it came through the content editor.

A commit request larger than one megabyte is refused rather than passed on
without the editor's name. Images and other large files travel through a
different request that carries no authorship, so the limit does not affect
them.
