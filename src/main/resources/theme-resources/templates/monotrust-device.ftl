<#import "template.ftl" as layout>
<@layout.registrationLayout; section>
  <#if section = "header">
    ${msg("monotrustTitle")}
  <#elseif section = "form">
    <form id="kc-monotrust-form" class="${properties.kcFormClass!}" action="${url.loginAction}" method="post">
      <p class="monotrust-text">${msg("monotrustText", monotrustDays)}</p>
      <p class="${properties.kcFormHelperTextClass!} monotrust-hint"><bdi>${monotrustDevice}</bdi> · ${msg("monotrustHint")}</p>
      <div class="${properties.kcFormGroupClass!}">
        <button class="${properties.kcButtonClass!} ${properties.kcButtonPrimaryClass!} ${properties.kcButtonBlockClass!} ${properties.kcButtonLargeClass!}"
                type="submit" name="trust" value="yes">${msg("monotrustYes")}</button>
      </div>
      <div class="${properties.kcFormGroupClass!}">
        <button class="${properties.kcButtonClass!} ${properties.kcButtonSecondaryClass!properties.kcButtonDefaultClass!} ${properties.kcButtonBlockClass!} ${properties.kcButtonLargeClass!}"
                type="submit" name="trust" value="no">${msg("monotrustNo")}</button>
      </div>
    </form>
  </#if>
</@layout.registrationLayout>
