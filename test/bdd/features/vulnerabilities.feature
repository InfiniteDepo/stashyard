# SPDX-License-Identifier: Apache-2.0
Feature: Vulnerability gate
  Downloads are checked against vulnerability advisories when they are served.

  Background:
    Given an advisory "CVE-2020-8203" of severity "HIGH" for npm package "lodash" fixed in "4.17.19"
    And a local generic repository "js"
    And the administrator uploaded npm package "lodash" version "4.17.15" to "js"
    And the administrator uploaded npm package "lodash" version "4.17.21" to "js"

  Scenario: a vulnerable npm version is blocked
    When the administrator downloads npm package "lodash" version "4.17.15" from "js"
    Then the request is refused with 403
    And the response names "CVE-2020-8203"

  Scenario: a fixed npm version is served
    When the administrator downloads npm package "lodash" version "4.17.21" from "js"
    Then the request succeeds

  Scenario: report-only mode serves the vulnerable version
    Given repository "js" reports vulnerabilities instead of blocking
    When the administrator downloads npm package "lodash" version "4.17.15" from "js"
    Then the request succeeds
