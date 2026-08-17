from fastapi import FastAPI

app = FastAPI()


@app.post("/release-gate")
def release_gate(data: dict):
    violations = []

    workflow = data["workflow"]
    image = data["image"]

    # Permissions
    expected_permissions = {
        "contents": "read",
        "packages": "write",
        "id-token": "none"
    }

    if workflow["permissions"] != expected_permissions:
        violations.append("EXCESS_PERMISSION")

    # Pull request rules
    if data["event"] == "pull_request":
        if workflow["trigger"] != "pull_request":
            violations.append("UNSAFE_PR_TRIGGER")

        if (
            workflow["testsPassed"] is not True
            or workflow["matrixComplete"] is not True
            or workflow["failFast"] is not False
        ):
            violations.append("TESTS_INCOMPLETE")

    # Action pinning
    for action in workflow["actions"]:
        if action["owner"] == "actions":
            continue

        ref = action["ref"]

        if not (
            len(ref) == 40
            and all(c in "0123456789abcdef" for c in ref)
        ):
            violations.append("MUTABLE_ACTION")
            break

    # Docker image rules
    if image["multiStage"] is not True:
        violations.append("SINGLE_STAGE_IMAGE")

    if image["runsAsRoot"] is not False:
        violations.append("ROOT_RUNTIME")

    if image["secretMode"] not in ("none", "buildkit"):
        violations.append("SECRET_IN_LAYER")

    if image["criticalVulnerabilities"] != 0:
        violations.append("CRITICAL_CVE")

    if image["digestPinned"] is not True:
        violations.append("UNPINNED_IMAGE")

    # Production rules
    if data["target"] == "production":

        if not (
            data["event"] == "push"
            and data["ref"] == "refs/heads/main"
        ):
            violations.append("INVALID_PRODUCTION_REF")

        if workflow.get("environmentApproval") is not True:
            violations.append("APPROVAL_REQUIRED")

    return {
        "decision": "promote" if len(violations) == 0 else "block",
        "violations": violations
    }


@app.get("/")
def home():
    return {"status": "ok"}