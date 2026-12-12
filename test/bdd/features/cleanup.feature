# SPDX-License-Identifier: Apache-2.0
Feature: Cleanup and retention
  Cleanup rules remove what is no longer needed and never touch what must be kept.

  Scenario: snapshots older than 30 days are removed, releases are kept forever
    Given a local generic repository "builds" where "snapshots/**" older than 30 days is cleaned up and "releases/**" is kept forever
    And the administrator uploaded "snapshots/old.tgz" to "builds"
    And the administrator uploaded "snapshots/new.tgz" to "builds"
    And the administrator uploaded "releases/1.0.tgz" to "builds"
    And "snapshots/old.tgz" and "releases/1.0.tgz" in "builds" were last changed 40 days ago
    When the cleanup of "builds" runs
    Then "snapshots/old.tgz" does not exist in "builds"
    And "snapshots/new.tgz" exists in "builds"
    And "releases/1.0.tgz" exists in "builds"

  Scenario: an artifact under legal hold is never removed
    Given a local generic repository "builds" where "snapshots/**" older than 30 days is cleaned up and "releases/**" is kept forever
    And the administrator uploaded "snapshots/held.tgz" to "builds"
    And "snapshots/held.tgz" in "builds" was last changed 40 days ago
    And "snapshots/held.tgz" in "builds" is under legal hold
    When the cleanup of "builds" runs
    Then "snapshots/held.tgz" exists in "builds"
