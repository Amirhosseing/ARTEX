import { mockHandle } from "@/lib/mock/handler.ts";
import assert from "node:assert/strict";
import test from "node:test";

const task = "t-acme-web";

test("mock reassessment GET starts empty and returns a valid ReassessmentPlan", async () => {
  const plan = await mockHandle("GET", `/tasks/${task}/reassessment`);
  assert.equal(plan.task_id, 1);
  assert.deepEqual(plan.items, []);
});

test("mock reassessment POST persists a plan that a later GET returns", async () => {
  const posted = await mockHandle("POST", `/tasks/${task}/reassessment`, JSON.stringify({ reason: "token refresh" }));
  assert.equal(posted.task_id, 1);
  assert.equal(posted.reason, "token refresh");
  assert.equal(posted.mode, "goal");
  assert.ok(Date.parse(posted.requested_at) > 0);
  assert.equal(posted.items.length, posted.candidates - posted.omitted);
  assert.ok(posted.items.length > 0);
  assert.ok(posted.items.length <= 20);

  const polled = await mockHandle("GET", `/tasks/${task}/reassessment`);
  assert.deepEqual(polled, posted);

  const limited = await mockHandle(
    "POST",
    `/tasks/${task}/reassessment`,
    JSON.stringify({ reason: "focused", limit: 2 }),
  );
  assert.equal(limited.reason, "focused");
  assert.equal(limited.items.length, 2);
  assert.equal(limited.omitted, limited.candidates - 2);
  const afterLimit = await mockHandle("GET", `/tasks/${task}/reassessment`);
  assert.deepEqual(afterLimit, limited);
});

test("mock reassessment rejects an invalid limit and truncates an empty reason to operator", async () => {
  await assert.rejects(
    mockHandle("POST", `/tasks/${task}/reassessment`, JSON.stringify({ limit: 51 })),
    /limit must be between 1 and 50/,
  );
  const defaulted = await mockHandle("POST", `/tasks/${task}/reassessment`, JSON.stringify({}));
  assert.equal(defaulted.reason, "operator");
  assert.equal(defaulted.items.length <= 20, true);
});

test("mock reassessment is tracked per task and is unknown for a missing task", async () => {
  const other = "t-acme-api";
  const otherPlan = await mockHandle("GET", `/tasks/${other}/reassessment`);
  assert.deepEqual(otherPlan.items, []);
  assert.notEqual(otherPlan.task_id, 1);

  const posted = await mockHandle("POST", `/tasks/${other}/reassessment`, JSON.stringify({ reason: "api pass" }));
  const mainPlan = await mockHandle("GET", `/tasks/${task}/reassessment`);
  assert.notEqual(mainPlan.reason, "api pass");
  assert.equal((await mockHandle("GET", `/tasks/${other}/reassessment`)).reason, posted.reason);

  await assert.rejects(mockHandle("POST", "/tasks/missing/reassessment", JSON.stringify({})), /task not found/);
});
