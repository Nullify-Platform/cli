## Before the commit, not after it

A problem in the staged change shows in the status bar and the Problems panel. When there is none, you see nothing.

The editor does not let an extension stop a commit. A Git hook can stop one, against your workspace Git policy, while you are signed in.

The hook before each push does more when your workspace has no active Git policy: it runs an AI review of each branch or tag that you push, which **uses credits**. It is not selected unless you choose it.
