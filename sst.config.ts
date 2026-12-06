/// <reference path="./.sst/platform/config.d.ts" />
// hmob relay on AWS: CloudFront → API Gateway WebSocket → Rust Lambda → DynamoDB.
// See docs/superpowers/specs/2026-12-06-aws-relay-design.md ("Architecture", "IAM").
//
// Settings come from non-secret environment variables (all optional; scripts/deploy.sh
// sets every one, from the stage's stored settings; the defaults are in defaults.json):
//   HMOB_DOMAIN            custom domain for the relay URL (a public Route 53 zone for its parent must exist)
//   HMOB_RATE, HMOB_BURST  API Gateway stage throttle (messages/s)
//   HMOB_CONCURRENCY       relay reserved concurrency, 0 = no reservation
//   HMOB_AUTH_CONCURRENCY  authorizer reserved concurrency, 0 = no reservation
//   HMOB_WARM              relay provisioned concurrency, 0 = off
//   HMOB_WAF_ARN           an existing CLOUDFRONT-scope web ACL to attach
//   HMOB_BUDGET_EMAIL      creates a monthly AWS Budgets cost alert to this address
//   HMOB_ALERT_EMAIL       subscribes this address to the denied-connects alarm's SNS topic
//   HMOB_SLACK             WORKSPACE/CHANNEL: posts that alarm to a Slack channel through Amazon Q
//                          Developer in chat applications (the account must have authorized the workspace)
// and from SST secrets (`sst secret load`, never argv):
//   TokenDigest   hex SHA-256 of "Bearer " + credential (the credential itself never reaches AWS)
//   OriginValue   the x-hmob-origin value CloudFront sends
//   OriginAccept  comma-separated origin values the authorizer accepts; must include OriginValue

const ORIGIN_HEADER = "x-hmob-origin";
// The credential and the origin value are 32 random bytes, base64url: 43 characters.
const ORIGIN_VALUE = /^[A-Za-z0-9_-]{43}$/;
// Denied connects (401 and 403) per 5 minutes that raise the alarm. A phone retrying a
// stale credential with backoff stays well below it; a guessing client does not.
const DENIED_CONNECTS_ALARM = 20;
// Monthly cost alert threshold for HMOB_BUDGET_EMAIL (USD); typical use is about $10.
// The budget covers the whole account, not only this stack: filtering by the SST tags needs
// activated cost-allocation tags, without which a filtered budget would silently read $0.
const BUDGET_USD = "20";

function intEnv(name: string, fallback: number, min: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return fallback;
  if (!/^\d+$/.test(raw) || Number(raw) < min) throw new Error(`${name} must be an integer >= ${min}`);
  return Number(raw);
}

export default $config({
  app(input) {
    return {
      name: "hmob-aws-relay",
      home: "aws",
      removal: "remove",
      providers: { aws: { region: (process.env.AWS_REGION as aws.Region | undefined) ?? "ap-northeast-1" } },
    };
  },
  async run() {
    const { createHash } = await import("node:crypto");
    const { readFileSync } = await import("node:fs");
    const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
    // The one place the defaults live; deploy.sh and the tests read it too.
    const defaults = JSON.parse(readFileSync("defaults.json", "utf8")) as Record<
      "rate" | "burst" | "concurrency" | "authConcurrency" | "warm",
      number
    >;

    const domain = process.env.HMOB_DOMAIN || undefined;
    const wafArn = process.env.HMOB_WAF_ARN || undefined;
    const budgetEmail = process.env.HMOB_BUDGET_EMAIL || undefined;
    const alertEmail = process.env.HMOB_ALERT_EMAIL || undefined;
    const slack = process.env.HMOB_SLACK || undefined;
    if (slack && !/^[A-Z0-9]{2,32}\/[A-Za-z0-9]{2,32}$/.test(slack)) {
      throw new Error("HMOB_SLACK must be WORKSPACE/CHANNEL, the Slack workspace ID and channel ID");
    }
    // Letters, digits and hyphens only: the stage name is embedded in the access-log JSON format.
    if (!/^[A-Za-z0-9-]+$/.test($app.stage)) throw new Error("the stage name must be letters, digits and hyphens");
    const rate = intEnv("HMOB_RATE", defaults.rate, 1);
    const burst = intEnv("HMOB_BURST", defaults.burst, 1);
    const concurrency = intEnv("HMOB_CONCURRENCY", defaults.concurrency, 0);
    const authConcurrency = intEnv("HMOB_AUTH_CONCURRENCY", defaults.authConcurrency, 0);
    const warm = intEnv("HMOB_WARM", defaults.warm, 0);
    if (concurrency > 0 && concurrency < burst + 10) {
      throw new Error("HMOB_CONCURRENCY must be 0 or at least HMOB_BURST + 10");
    }
    if (concurrency > 0 && warm > concurrency) throw new Error("HMOB_WARM must not exceed HMOB_CONCURRENCY");
    if (domain && !/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.){2,}[a-z]{2,63}$/.test(domain)) {
      throw new Error("HMOB_DOMAIN must be a lower-case host name with a parent zone, e.g. relay.example.com");
    }

    // The API Gateway account-wide CloudWatch role is set outside the stack
    // (scripts/deploy.sh). SST's WebSocket component would otherwise create
    // one and set it account-wide when none is set; refuse instead.
    $transform(aws.iam.Role, (_args, _opts, name) => {
      if (name === "APIGatewayPushToCloudWatchLogsRole") {
        throw new Error(
          "API Gateway has no CloudWatch role in this account and region; scripts/deploy.sh sets one before deploying",
        );
      }
    });

    // --- Secrets: digests are computed here, the authorizer only ever sees digests.
    const tokenDigest = new sst.Secret("TokenDigest");
    const originValue = new sst.Secret("OriginValue");
    const originAccept = new sst.Secret("OriginAccept");
    const tokenHex = tokenDigest.value.apply((d) => {
      const v = d.trim().toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(v)) throw new Error("TokenDigest must be 64 hex characters");
      return v;
    });
    // Not secret: the first 16 hex digits of a digest name the credential generation.
    const gen = $util.unsecret(tokenHex.apply((d) => d.slice(0, 16)));
    // Checked as is (no trimming), so the value CloudFront sends is byte for byte the one hashed.
    const origin = originValue.value.apply((v) => {
      if (!ORIGIN_VALUE.test(v)) throw new Error("OriginValue must be 43 base64url characters");
      return v;
    });
    const originDigests = $util.all([origin, originAccept.value]).apply(([current, accepted]) => {
      const values = accepted.split(",");
      if (!values.every((v) => ORIGIN_VALUE.test(v))) {
        throw new Error("OriginAccept must be a comma-separated list of 43-character base64url values");
      }
      if (!values.includes(current)) throw new Error("OriginAccept must include OriginValue");
      return [...new Set(values.map(sha256))].join(",");
    });

    // --- Table: one string key, TTL on `exp`; on-demand, AWS-owned key.
    const table = new sst.aws.Dynamo("Table", {
      fields: { pk: "string" },
      primaryIndex: { hashKey: "pk" },
      ttl: "exp",
    });

    // --- WebSocket API, one stage `$default`.
    const api = new sst.aws.ApiGatewayWebSocket("Api", {
      accessLog: { retention: "2 weeks" },
      transform: {
        stage: (args) => {
          args.defaultRouteSettings = {
            throttlingRateLimit: rate,
            throttlingBurstLimit: burst,
            loggingLevel: "OFF",
            dataTraceEnabled: false,
          };
          // No headers, user agent, source IP (a CloudFront edge anyway) or body.
          args.accessLogSettings = $output(args.accessLogSettings!).apply((s) => ({
            ...s,
            // `error.messageString` would be valid only when an error exists (it is a bare `-`
            // otherwise), so the plain message is quoted here; API Gateway's messages carry no quotes.
            format:
              '{"requestTime":"$context.requestTime","requestId":"$context.requestId",' +
              '"connectionId":"$context.connectionId","eventType":"$context.eventType",' +
              '"routeKey":"$context.routeKey","status":"$context.status",' +
              // No integration status: for a WebSocket API it is always `-`.
              '"authorizerStatus":"$context.authorizer.status",' +
              '"error":"$context.error.message",' +
              // A literal, for the metric filter's Stage dimension (dimensions must come from log fields).
              `"stage":"${$app.stage}"}`,
          }));
        },
      },
    });

    // --- Functions: Rust on provided.al2023, arm64, 128 MB, JSON logs at WARN,
    // each with its own log group and a role that can write only to it.
    function logGroup(name: string) {
      // Named after app and stage, so an operator finds it; stages do not collide.
      return new aws.cloudwatch.LogGroup(`${name}Logs`, {
        name: `/aws/lambda/${$app.name}-${$app.stage}-${name.toLowerCase()}`,
        retentionInDays: 14,
      });
    }
    function writeLogs(group: aws.cloudwatch.LogGroup) {
      return {
        actions: ["logs:CreateLogStream", "logs:PutLogEvents"],
        resources: [$interpolate`${group.arn}:*`],
      };
    }
    // Both functions set `dev: false`: never replaced by a live stub under `sst dev`, whose role
    // grants appsync:* on every resource.
    const fnTransform = {
      role: (args: aws.iam.RoleArgs) => {
        // Lambda alone. SST 4.17.2 tests `!dev` on an Output (always false), so its default
        // trust also names the account root, i.e. any principal of the account allowed sts:AssumeRole.
        args.assumeRolePolicy = aws.iam.assumeRolePolicyForPrincipal({ Service: "lambda.amazonaws.com" });
        // No AWSLambdaBasicExecutionRole (logs on every group): writeLogs grants the function's own group.
        args.managedPolicyArns = [];
      },
      function: (args: aws.lambda.FunctionArgs) => {
        args.loggingConfig = $output(args.loggingConfig!).apply((c) => ({ ...c, systemLogLevel: "WARN" }));
        // Nothing is linked and the Rust code reads no SST resource file, so no SST key in the environment.
        args.environment = $output(args.environment!).apply((e) => {
          const variables = { ...(e?.variables ?? {}) };
          delete variables.SST_KEY;
          delete variables.SST_KEY_FILE;
          return { variables };
        });
      },
    };

    const authLogs = logGroup("Authorizer");
    const authorizerFn = new sst.aws.Function("Authorizer", {
      description: "hmob relay $connect authorizer",
      runtime: "rust",
      handler: "relay.authorizer",
      dev: false,
      architecture: "arm64",
      memory: "128 MB",
      timeout: "3 seconds",
      logging: { format: "json", logGroup: authLogs.name },
      concurrency: authConcurrency > 0 ? { reserved: authConcurrency } : undefined,
      environment: { TOKEN_DIGEST: tokenHex, ORIGIN_DIGESTS: originDigests },
      permissions: [writeLogs(authLogs)],
      transform: fnTransform,
    });

    const relayLogs = logGroup("Relay");
    const executionArn = api.nodes.api.executionArn;
    const relayFn = new sst.aws.Function("Relay", {
      description: "hmob relay",
      runtime: "rust",
      handler: "relay.relay",
      dev: false,
      architecture: "arm64",
      memory: "128 MB",
      timeout: "5 seconds",
      logging: { format: "json", logGroup: relayLogs.name },
      versioning: warm > 0 ? true : undefined,
      concurrency:
        concurrency > 0 || warm > 0
          ? { reserved: concurrency > 0 ? concurrency : undefined, provisioned: warm > 0 ? warm : undefined }
          : undefined,
      environment: { TABLE: table.name, MGMT_ENDPOINT: api.managementEndpoint, GEN: gen },
      // Explicit grants instead of `link`, which would grant dynamodb:* and
      // ManageConnections on every stage and method.
      permissions: [
        {
          actions: ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem"],
          resources: [table.arn],
        },
        {
          actions: ["execute-api:ManageConnections"],
          resources: [
            $interpolate`${executionArn}/$default/POST/@connections/*`,
            $interpolate`${executionArn}/$default/DELETE/@connections/*`,
          ],
        },
        writeLogs(relayLogs),
      ],
      transform: fnTransform,
    });
    // With provisioned concurrency the routes target the published version, where the warm instances are.
    const relayTarget = warm > 0 ? relayFn.nodes.function.qualifiedArn : relayFn.arn;

    const authorizer = api.addAuthorizer("Connect", {
      lambda: {
        function: authorizerFn.arn,
        // API Gateway refuses a connect missing either header before invoking
        // the function; the function also denies it.
        identitySources: ["route.request.header.Authorization", `route.request.header.${ORIGIN_HEADER}`],
      },
    });
    api.route("$connect", relayTarget, { auth: { lambda: authorizer.id } });
    api.route("$disconnect", relayTarget);
    api.route("$default", relayTarget);

    // --- CloudFront in front: no caching, all viewer headers but Host, the origin header added.
    const cachePolicy = new aws.cloudfront.CachePolicy("EdgeNoCache", {
      comment: "A terminal stream must never be cached.",
      defaultTtl: 0,
      minTtl: 0,
      maxTtl: 0,
      parametersInCacheKeyAndForwardedToOrigin: {
        cookiesConfig: { cookieBehavior: "none" },
        headersConfig: { headerBehavior: "none" },
        queryStringsConfig: { queryStringBehavior: "none" },
      },
    });
    const originPolicy = new aws.cloudfront.OriginRequestPolicy("EdgeWsUpgrade", {
      comment: "WebSocket upgrade headers; Host stays the execute-api name.",
      cookiesConfig: { cookieBehavior: "none" },
      headersConfig: { headerBehavior: "allExcept", headers: { items: ["Host"] } },
      queryStringsConfig: { queryStringBehavior: "none" },
    });

    let viewerCertificate: aws.types.input.cloudfront.DistributionViewerCertificate = {
      cloudfrontDefaultCertificate: true,
    };
    let zoneId: $util.Output<string> | undefined;
    if (domain) {
      const parent = domain.slice(domain.indexOf(".") + 1);
      // An existing public zone only; this stack never creates one.
      zoneId = aws.route53.getZoneOutput({ name: parent, privateZone: false }).zoneId;
      const useast1 = new aws.Provider("UsEast1", { region: "us-east-1" });
      const cert = new aws.acm.Certificate(
        "EdgeCert",
        { domainName: domain, validationMethod: "DNS" },
        { provider: useast1 },
      );
      const dvo = cert.domainValidationOptions[0];
      const certRecord = new aws.route53.Record("EdgeCertValidation", {
        zoneId,
        name: dvo.resourceRecordName,
        type: dvo.resourceRecordType,
        records: [dvo.resourceRecordValue],
        ttl: 60,
        allowOverwrite: false,
      });
      const validated = new aws.acm.CertificateValidation(
        "EdgeCertValidated",
        { certificateArn: cert.arn, validationRecordFqdns: [certRecord.fqdn] },
        { provider: useast1 },
      );
      viewerCertificate = {
        acmCertificateArn: validated.certificateArn,
        sslSupportMethod: "sni-only",
        minimumProtocolVersion: "TLSv1.2_2021",
      };
    }

    // CloudFront talks to the execute-api name; originPath picks the `$default` stage there.
    const originHost = api.nodes.api.apiEndpoint.apply((u) => new URL(u.replace(/^wss:/, "https:")).host);
    const dist = new aws.cloudfront.Distribution("Edge", {
      enabled: true,
      comment: `hmob relay ${$app.stage}`,
      httpVersion: "http2",
      isIpv6Enabled: true,
      priceClass: "PriceClass_All",
      aliases: domain ? [domain] : [],
      viewerCertificate,
      webAclId: wafArn,
      origins: [
        {
          originId: "ws",
          domainName: originHost,
          originPath: "/$default",
          // CloudFront overwrites a viewer-sent header of the same name.
          customHeaders: [{ name: ORIGIN_HEADER, value: origin }],
          customOriginConfig: {
            httpPort: 80,
            httpsPort: 443,
            originProtocolPolicy: "https-only",
            originSslProtocols: ["TLSv1.2"],
            originReadTimeout: 60,
            originKeepaliveTimeout: 60,
          },
        },
      ],
      defaultCacheBehavior: {
        targetOriginId: "ws",
        viewerProtocolPolicy: "https-only",
        // A WebSocket upgrade is a GET; nothing else reaches the origin.
        allowedMethods: ["GET", "HEAD"],
        cachedMethods: ["GET", "HEAD"],
        compress: false,
        cachePolicyId: cachePolicy.id,
        originRequestPolicyId: originPolicy.id,
      },
      restrictions: { geoRestriction: { restrictionType: "none" } },
    });
    if (domain && zoneId) {
      for (const type of ["A", "AAAA"]) {
        new aws.route53.Record(`Edge${type}`, {
          zoneId,
          name: domain,
          type,
          aliases: [{ name: dist.domainName, zoneId: dist.hostedZoneId, evaluateTargetHealth: false }],
          allowOverwrite: false,
        });
      }
    }

    // --- Alert on repeated denied connects: the access log sees both API Gateway's own 401s
    // (a missing header, authorizer not run) and the authorizer's 403s.
    new aws.cloudwatch.LogMetricFilter("DeniedConnects", {
      logGroupName: api.nodes.logGroup.name,
      pattern: '{ $.eventType = "CONNECT" && ($.status = "401" || $.status = "403") }',
      metricTransformation: {
        namespace: "hmob-relay",
        name: "DeniedConnects",
        value: "1",
        dimensions: { Stage: "$.stage" },
      },
    });
    // No SSE: CloudWatch cannot publish to a topic encrypted with the AWS-managed aws/sns key,
    // and the alarm messages carry no credential and no message content.
    const alerts = new aws.sns.Topic("Alerts", {});
    if (alertEmail) {
      new aws.sns.TopicSubscription("AlertsEmail", { topic: alerts.arn, protocol: "email", endpoint: alertEmail });
    }
    const alarm = new aws.cloudwatch.MetricAlarm("DeniedConnectsAlarm", {
      alarmDescription: `hmob relay ${$app.stage}: ${DENIED_CONNECTS_ALARM} or more denied connects in 5 minutes`,
      namespace: "hmob-relay",
      metricName: "DeniedConnects",
      dimensions: { Stage: $app.stage },
      statistic: "Sum",
      period: 300,
      evaluationPeriods: 1,
      threshold: DENIED_CONNECTS_ALARM,
      comparisonOperator: "GreaterThanOrEqualToThreshold",
      treatMissingData: "notBreaching",
      alarmActions: [alerts.arn],
      okActions: [alerts.arn],
    });
    // Replaces SNS's default policy (every principal of the account may publish, subscribe or
    // change the topic, so could silence the alarm): only this alarm may publish. Managing the
    // topic is left to the deployer's own identity policies.
    const account = aws.getCallerIdentityOutput({}).accountId;
    new aws.sns.TopicPolicy("AlertsPolicy", {
      arn: alerts.arn,
      policy: $jsonStringify({
        Version: "2012-10-17",
        Statement: [
          {
            Sid: "AlarmPublishesOnly",
            Effect: "Allow",
            Principal: { Service: "cloudwatch.amazonaws.com" },
            Action: "sns:Publish",
            Resource: alerts.arn,
            Condition: {
              StringEquals: { "aws:SourceAccount": account },
              ArnLike: { "aws:SourceArn": $interpolate`${alarm.arn}` },
            },
          },
        ],
      }),
    });

    if (slack) {
      const [slackTeamId, slackChannelId] = slack.split("/");
      // The service reads CloudWatch to draw the alarm's graph; nothing else. The same policy
      // is the channel guardrail: without one the service applies AdministratorAccess to what
      // channel members may run through the bot.
      const chatRead = new aws.iam.Policy("AlertsChatRead", {
        policy: JSON.stringify({
          Version: "2012-10-17",
          Statement: [
            {
              Effect: "Allow",
              Action: ["cloudwatch:Describe*", "cloudwatch:Get*", "cloudwatch:List*"],
              Resource: "*",
            },
          ],
        }),
      });
      const chatRole = new aws.iam.Role("AlertsChatRole", {
        assumeRolePolicy: $jsonStringify({
          Version: "2012-10-17",
          Statement: [
            {
              Effect: "Allow",
              Principal: { Service: "chatbot.amazonaws.com" },
              Action: "sts:AssumeRole",
              Condition: { StringEquals: { "aws:SourceAccount": account } },
            },
          ],
        }),
      });
      new aws.iam.RolePolicyAttachment("AlertsChatReadAttach", { role: chatRole.name, policyArn: chatRead.arn });
      new aws.chatbot.SlackChannelConfiguration("AlertsSlack", {
        // The service's API is in a few regions only; the configuration itself is global.
        region: "us-east-2",
        // Account-wide name (the configuration has no region): a stage name may recur in another region.
        configurationName: `hmob-relay-${process.env.AWS_REGION ?? "ap-northeast-1"}-${$app.stage}`,
        slackTeamId,
        slackChannelId,
        iamRoleArn: chatRole.arn,
        guardrailPolicyArns: [chatRead.arn],
        snsTopicArns: [alerts.arn],
        userAuthorizationRequired: false,
        // NONE: the service would log to a group outside this stack, without retention.
        loggingLevel: "NONE",
      });
    }

    if (budgetEmail) {
      new aws.budgets.Budget("Budget", {
        budgetType: "COST",
        timeUnit: "MONTHLY",
        limitAmount: BUDGET_USD,
        limitUnit: "USD",
        notifications: [
          {
            comparisonOperator: "GREATER_THAN",
            threshold: 80,
            thresholdType: "PERCENTAGE",
            notificationType: "ACTUAL",
            subscriberEmailAddresses: [budgetEmail],
          },
          {
            comparisonOperator: "GREATER_THAN",
            threshold: 100,
            thresholdType: "PERCENTAGE",
            notificationType: "FORECASTED",
            subscriberEmailAddresses: [budgetEmail],
          },
        ],
      });
    }

    return {
      url: domain ? `wss://${domain}` : $interpolate`wss://${dist.domainName}`,
      // The CloudFront address, also with a domain: deploy.sh recognises a host still using it.
      edgeUrl: $interpolate`wss://${dist.domainName}`,
      executeApiUrl: api.url,
      table: table.name,
      mgmtEndpoint: api.managementEndpoint,
      distributionId: dist.id,
      gen,
    };
  },
});
