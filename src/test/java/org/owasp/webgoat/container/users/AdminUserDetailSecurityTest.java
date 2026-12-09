/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.users;

import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.owasp.webgoat.container.WebSecurityConfig;
import org.owasp.webgoat.container.i18n.PluginMessages;
import org.owasp.webgoat.container.session.Course;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

@WebMvcTest(AdminController.class)
@ContextConfiguration(classes = {AdminController.class, WebSecurityConfig.class})
class AdminUserDetailSecurityTest {

  private static final String USER_DETAIL = "/service/admin/users/{username}";
  private static final String EXISTING_USER = "testuser";

  @Autowired private MockMvc mockMvc;
  @MockitoBean private UserService userService;
  @MockitoBean private UserProgressRepository userProgressRepository;
  @MockitoBean private Course course;
  @MockitoBean private PluginMessages pluginMessages;
  @MockitoBean private ClientRegistrationRepository clientRegistrationRepository;

  @BeforeEach
  void setUp() {
    when(userService.getAllUsers())
        .thenReturn(List.of(new WebGoatUser(EXISTING_USER, "test-password", WebGoatUser.ROLE_USER)));
  }

  @Test
  void anonymousAjaxRequestIsRejected() throws Exception {
    mockMvc
        .perform(
            get(USER_DETAIL, EXISTING_USER)
                .accept(MediaType.APPLICATION_JSON)
                .header("X-Requested-With", "XMLHttpRequest"))
        .andExpect(status().isUnauthorized())
        .andExpect(content().string(""));

    verifyNoInteractions(userService, userProgressRepository);
  }

  @Test
  void authenticatedUserWithoutAdminAuthorityIsRejected() throws Exception {
    mockMvc
        .perform(
            get(USER_DETAIL, EXISTING_USER)
                .accept(MediaType.APPLICATION_JSON)
                .with(user("student").authorities(new SimpleGrantedAuthority("WEBGOAT_USER"))))
        .andExpect(status().isForbidden())
        .andExpect(content().string(""));

    verifyNoInteractions(userService, userProgressRepository);
  }

  @Test
  void unsupportedAcceptHeaderIsRejected() throws Exception {
    mockMvc
        .perform(
            get(USER_DETAIL, EXISTING_USER)
                .accept("application/x-webgoat-test")
                .with(admin()))
        .andExpect(status().isNotAcceptable())
        .andExpect(content().string(""));
  }

  @Test
  void missingUserIsReportedWithoutReturningUserData() throws Exception {
    mockMvc
        .perform(
            get(USER_DETAIL, "missing-user").accept(MediaType.APPLICATION_JSON).with(admin()))
        .andExpect(status().isNotFound())
        .andExpect(content().string(""));

    verifyNoInteractions(userProgressRepository);
  }

  @Test
  void administratorCanReadExistingUserAsJson() throws Exception {
    mockMvc
        .perform(get(USER_DETAIL, EXISTING_USER).accept(MediaType.APPLICATION_JSON).with(admin()))
        .andExpect(status().isOk())
        .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
        .andExpect(jsonPath("$.username").value(EXISTING_USER));
  }

  private static RequestPostProcessor admin() {
    return user("admin").authorities(new SimpleGrantedAuthority("WEBGOAT_ADMIN"));
  }
}
