# Personal and company workspaces

API Guardian supports private personal projects and shared company projects. There is no public company directory, public membership search or shareable invitation link. `GET /companies` returns only the signed-in user's memberships.

## Start a team

1. Open **Settings → Company association → Create company**. The creator becomes its owner.
2. Select the company in the sidebar workspace switcher. On **Overview**, choose **Manage company** to open company management directly on the Members tab. Open **Invitations**, enter an existing user's exact username and send the invitation. Regular members see **View company members** instead, without administration controls. Company management remains accessible from Settings too.
3. The recipient opens Settings and accepts or declines the invitation in their account. Use **Refresh company access** to fetch newly issued invitations without signing out. An invitation does not grant access until accepted.
4. Create a project and choose its workspace. All current company members can access company source, analyses and discussions. A personal project can be moved explicitly into one of its owner's companies by editing its workspace. Company projects cannot be moved back to personal ownership or another company.

Invitations target the registered user ID resolved from a normalized username, expire after seven days and can be revoked. They grant the Member role; the owner can promote a member afterward. Username input is trimmed and lowercased. The database enforces unique usernames, including a unique index on `lower(username)`, so case variations cannot identify separate accounts. Existing numeric user IDs remain the stable foreign keys.

## Roles

| Action | Owner | Admin | Member |
| --- | --- | --- | --- |
| View company projects, source and reports | Yes | Yes | Yes |
| Create projects, import source, review findings and request AI reviews | Yes | Yes | Yes |
| Post comments and edit/delete own comments | Yes | Yes | Yes |
| Moderate other users' comments | Yes | Yes | No |
| Edit/delete company projects and delete saved reports | Yes | Yes | No |
| Invite registered users and revoke invitations | Yes | Yes | No |
| Remove regular members | Yes | Yes | No |
| Appoint/demote/remove admins | Yes | No | No |
| Transfer ownership or delete the company | Yes | No | No |

There is one owner. Ownership must be transferred to another existing member before the owner can leave. After transfer, the former owner is an admin. Other users can leave directly. Company deletion requires deleting its projects first and removes memberships, invitations and company reports. Removing a member revokes subsequent access even to company projects or reports that user originally created. It preserves attributed discussion history. Already downloaded data cannot be recalled.

## Finding discussions

Each finding detail page has an independent **Discussion** section. Comments show the account username, timestamp, source hash and an edited indicator. Authors can edit their comments; company owners/admins can remove another author's comments but cannot rewrite them. Plain text is rendered without interpreting HTML. Review activity attributes status changes and comment actions to users.

Discussion matching uses the rule, finding title, original file paths, linked method/path identities and evidence messages. A matching finding in a later upload can retain its thread, with older comments marked as referring to an earlier source version. Ambiguous matches remain bound to the original upload to avoid merging unrelated conversations. Renamed files, different ZIP root paths or changed route identities may create a new thread; old comments are retained in the database but are not a separate historical-discussion browser. Deleted comments leave a removal activity entry rather than preserving their text.

AI reviews, deterministic findings, shared review status and human comments remain separate. Comments do not change scanner conclusions. AI still requires preview and explicit consent before sending excerpts to the configured provider.

## Scope and persistence

The sidebar switcher changes Overview, Projects, Findings, Entry points, Dependencies, Scan history and Reports to the selected workspace. Selection is remembered for the signed-in account in the current browser session. Profile preferences stay per user. Personal reports belong to their author; company reports are shared with current members and cannot be exported into a personal workspace through the report-creation API.

The API validates memberships and roles independently of the frontend. `X-Company-ID` selects aggregate scope; it grants no access by itself. Project and report IDs are checked separately against ownership or current membership, including source downloads, AI context, dependencies and verification results. Membership administration, project writes and discussion mutations are serialized in SQLite; bounded background analyses recheck access before saving results.

Existing projects migrate as personal projects, and existing reports remain personal. New company, membership, invitation, comment and activity tables are created automatically at backend startup. No existing source, accounts or reports are deleted by this migration. Restart the backend after updating; there are no new services or dependencies to install.

## Verification

Backend company tests cover normalized database uniqueness, private membership discovery, invitation acceptance/revocation/expiry, role boundaries, ownership transfer, personal/company isolation, cross-account comment permissions, source-version matching, report sharing and access revocation. Browser tests exercise a two-account team workflow and mobile settings, using temporary accounts and isolated test ports. The regular backend and frontend suites also cover existing personal workflows.
