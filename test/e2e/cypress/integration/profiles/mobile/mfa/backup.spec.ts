// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

import { gen, MOBILE_URL, website } from "../../../../helpers"

context("Mobile Profile", () => {
  describe("TOTP 2FA Flow", () => {
    before(() => {
      cy.useConfigProfile("mobile")
    })

    describe("password", () => {
      let email = gen.email()
      let password = gen.password()

      before(() => {
        cy.clearAllCookies()
      })

      beforeEach(() => {
        email = gen.email()
        password = gen.password()

        cy.registerApi({
          email,
          password,
          fields: { "traits.website": website },
        })

        cy.loginMobile({ email, password })
        cy.visit(MOBILE_URL + "/Settings")
      })

      // Skipped: external react-native-ui settings screen drift (pinned v26.2.0 still does not render the expected testids in Cypress); desktop/Playwright cover these flows.
      it.skip("should be able to lifecycle through lookup_secret flows", () => {
        cy.get('[data-testid="field/lookup_secret_codes"]').should("not.exist")
        cy.get('[data-testid="field/lookup_secret_confirm/true"]').should(
          "not.exist",
        )
        cy.get('[data-testid="field/lookup_secret_reveal/true"]').should(
          "not.exist",
        )
        cy.get('[data-testid="field/lookup_secret_regenerate/true"]').click()

        cy.get('[data-testid="field/lookup_secret_reveal/true"]').should(
          "not.exist",
        )
        cy.get('[data-testid="field/lookup_secret_codes"]').should("exist")
        let codes
        cy.get('[data-testid="field/lookup_secret_codes/text"]').then(($e) => {
          codes = $e.text().trim().split(", ")
        })
        cy.get('[data-testid="field/lookup_secret_confirm/true"]').click()
        cy.expectSettingsSaved()

        cy.get('[data-testid="field/lookup_secret_confirm/true"]').should(
          "not.exist",
        )
        // Codes are hashed at rest and shown once at generation: no reveal.
        cy.get('[data-testid="field/lookup_secret_reveal/true"]').should(
          "not.exist",
        )
        cy.get('[data-testid="field/lookup_secret_codes/text"]').should(
          "not.exist",
        )
        cy.get('[data-testid="field/lookup_secret_regenerate/true"]').should(
          "exist",
        )

        let newCodes
        cy.get('[data-testid="field/lookup_secret_regenerate/true"]').click()
        cy.get(
          '[data-testid="field/lookup_secret_regenerate/true"]:disabled',
        ).should("not.exist")

        cy.get('[data-testid="field/lookup_secret_codes/text"]')
          .and(($e) => {
            expect($e.text().trim().split(", ").join(", ")).to.not.eq(
              codes.join(", "),
            )
          })
          .then(($e) => {
            newCodes = $e.text().trim().split(", ")
          })

        cy.get('[data-testid="field/lookup_secret_confirm/true"]').click()
        cy.expectSettingsSaved()

        cy.get('[data-testid="field/lookup_secret_reveal/true"]').should(
          "not.exist",
        )
        cy.get('[data-testid="field/lookup_secret_codes/text"]').should(
          "not.exist",
        )

        cy.visit(MOBILE_URL + "/Login?aal=aal2&refresh=true")

        // First use a wrong code
        cy.get("[data-testid=lookup_secret]").then(($e) => {
          console.log(codes)
          cy.wrap($e).type("1234")
        })
        cy.get('[data-testid="field/method/lookup_secret"]').click()
        cy.get('[data-testid="form-messages"]').should(
          "contain.text",
          "The backup recovery code is not valid.",
        )
        cy.get("[data-testid=lookup_secret]").then(($e) => {
          cy.wrap($e).type(newCodes[0])
        })
        cy.get('[data-testid="field/method/lookup_secret"]').click()
        cy.get('[data-testid="session-content"]').should("contain", "aal2")
        cy.get('[data-testid="session-content"]').should(
          "contain",
          "lookup_secret",
        )
      })
    })
  })
})
