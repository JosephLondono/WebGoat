/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.users;

import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.containsString;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.owasp.webgoat.container.WebGoat;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * Negative tests for {@code POST /service/admin/users/{username}/reset-password}.
 *
 * <p>Unlike {@link AdminControllerTest} (standalone MockMvc, no security), these tests run the
 * real Spring Security filter chain and method security, so each one fails if the control it
 * checks is removed:
 *
 * <ul>
 *   <li>Authentication: an anonymous request is rejected with 401.
 *   <li>Authorization: a regular user (WEBGOAT_USER) is rejected with 403.
 *   <li>Input validation: a malformed username is rejected with 400.
 *   <li>Error handling: an internal failure does not leak details to the client.
 * </ul>
 */
@SpringBootTest(classes = WebGoat.class)
@TestPropertySource(
    locations = {
      "classpath:/application-webgoat.properties",
      "classpath:/application-webgoat-test.properties"
    })
class AdminResetPasswordNegativeTest {

  private static final String RESET_URL = "/service/admin/users/{username}/reset-password";

  @Autowired private WebApplicationContext wac;
  @MockitoBean private UserService userService;
  @MockitoBean private ClientRegistrationRepository clientRegistrationRepository;

  private MockMvc mockMvc;

  @BeforeEach
  void setUp() {
    mockMvc = MockMvcBuilders.webAppContextSetup(wac).apply(springSecurity()).build();
  }

  /** Authentication: without a session the request is rejected and nothing is reset. */
  @Test
  void anonymousUser_isRejectedWith401() throws Exception {
    mockMvc
        .perform(post(RESET_URL, "testuser").header("X-Requested-With", "XMLHttpRequest"))
        .andExpect(status().isUnauthorized());

    verify(userService, never()).resetPassword(anyString(), anyString());
  }

  /** Authorization: a logged-in user without WEBGOAT_ADMIN cannot reset passwords. */
  @Test
  void regularUser_isRejectedWith403() throws Exception {
    mockMvc
        .perform(post(RESET_URL, "testuser").with(user("normaluser").authorities(() -> "WEBGOAT_USER")))
        .andExpect(status().isForbidden());

    verify(userService, never()).resetPassword(anyString(), anyString());
  }

  /** Input validation: a username outside the registration rules never reaches the service. */
  @Test
  void malformedUsername_isRejectedWith400() throws Exception {
    mockMvc
        .perform(post(RESET_URL, "admin' OR '1'='1").with(admin()))
        .andExpect(status().isBadRequest());

    verify(userService, never()).resetPassword(anyString(), anyString());
  }

  /** Error handling: an unexpected failure returns a generic error without internal details. */
  @Test
  void internalError_doesNotLeakDetails() throws Exception {
    doThrow(new IllegalStateException("jdbc:hsqldb:file:/data/webgoat user=sa"))
        .when(userService)
        .resetPassword(eq("testuser"), anyString());

    mockMvc
        .perform(post(RESET_URL, "testuser").with(admin()))
        .andExpect(status().isNotFound())
        .andExpect(content().string(not(containsString("jdbc"))))
        .andExpect(content().string(not(containsString("temporaryPassword"))));
  }

  private static org.springframework.test.web.servlet.request.RequestPostProcessor admin() {
    return user("adminuser").authorities(() -> "WEBGOAT_ADMIN");
  }
}
