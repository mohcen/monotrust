<#import "template.ftl" as layout>
<@layout.emailLayout>
<p>${msg("monotrustAlertIntro", realmName)}</p>
<p>
${msg("monotrustAlertDevice")}: <bdi>${device}</bdi><br>
${msg("monotrustAlertApp")}: <bdi>${app}</bdi><br>
${msg("monotrustAlertTime")}: <bdi>${time}</bdi><br>
${msg("monotrustAlertIp")}: <bdi dir="ltr">${ip}</bdi>
</p>
<p>${msg("monotrustAlertKnown")}</p>
<p>${msg("monotrustAlertUnknown")}</p>
<p><a href="${link}">${msg("monotrustAlertLink")}</a></p>
</@layout.emailLayout>
