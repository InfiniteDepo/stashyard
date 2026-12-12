# SPDX-License-Identifier: Apache-2.0
Feature: Access control
  Repositories are private unless they allow anonymous reads, and each user may do only what a permission target
  grants them.

  Background:
    Given a local generic repository "libs"
    And the administrator uploaded "app/1.0/app.tgz" to "libs"
    And a user "dana" who may "read" "libs"

  Scenario: a reader cannot deploy
    When "dana" uploads "app/1.1/app.tgz" to "libs"
    Then the request is refused with 403
    And "app/1.1/app.tgz" does not exist in "libs"

  Scenario: a reader can download
    When "dana" downloads "app/1.0/app.tgz" from "libs"
    Then the request succeeds

  Scenario: a deployer can deploy
    Given a user "erin" who may "deploy" "libs"
    When "erin" uploads "app/1.1/app.tgz" to "libs"
    Then the request succeeds
    And "app/1.1/app.tgz" exists in "libs"

  Scenario: anonymous clients cannot read a private repository
    When an anonymous client downloads "app/1.0/app.tgz" from "libs"
    Then the request is refused with 401

  Scenario: anonymous clients can read a repository that allows it
    Given a local generic repository "public" that allows anonymous reads
    And the administrator uploaded "readme.txt" to "public"
    When an anonymous client downloads "readme.txt" from "public"
    Then the request succeeds
