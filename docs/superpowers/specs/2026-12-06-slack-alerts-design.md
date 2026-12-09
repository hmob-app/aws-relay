# Slack alerts — short design

**Intent.** The owner wants the relay's alarm (repeated denied connects) in a Slack
channel, not only by email. Other deployers get the same option.

**Approaches.**
1. *Chosen:* an optional deploy setting `--slack TEAM/CHANNEL`. The stack creates an
   Amazon Q Developer in chat applications (formerly AWS Chatbot) Slack channel
   configuration that subscribes to the existing alarm topic. No code, no secret,
   no cost; removed with the stage.
2. Subscribe the topic by hand to an existing channel configuration: outside the
   stack, so a removed stage leaves a dead subscription behind.
3. A Lambda posting to a Slack incoming webhook: one more function and a secret to
   keep, for what the managed integration already does.

**Design.**
- Setting `slack` = `<workspace id>/<channel id>`, kept in the stage's `Settings` like
  the other options; `--no-slack` removes it. Passed to `sst.config.ts` as `HMOB_SLACK`.
- Prerequisite, once per AWS account and Slack workspace, in a browser: authorize the
  workspace in the Amazon Q Developer in chat applications console, and invite
  `@Amazon Q` to the channel. `deploy.sh` refuses a workspace the account has not
  authorized, with that instruction.
- `aws.chatbot.SlackChannelConfiguration` in `us-east-2` (the service's API is not in
  every region; its configuration is global), SNS topic = the alarm topic.
- Its role trusts only `chatbot.amazonaws.com` (with `aws:SourceAccount` if the service
  sends it), and may only read CloudWatch (`cloudwatch:Describe*/Get*/List*`), which
  the service needs to draw the alarm's graph. The same policy is the channel
  guardrail, so nobody in the channel can run anything else through the bot (without
  a guardrail the service applies `AdministratorAccess`). No per-user roles.

**Builder's calls.**
- Logging level `NONE`: the service would otherwise create a log group outside the
  stack, without retention. A delivery problem is checked with the console's test
  message instead.
- Verified live by putting the alarm into `ALARM` with `set-alarm-state` and reading
  the channel; the alarm returns to `OK` on its next evaluation.
