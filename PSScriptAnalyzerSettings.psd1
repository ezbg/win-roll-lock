# Regles PSScriptAnalyzer exclues volontairement : le metier de win-roll-lock est
# justement de manipuler un mot de passe local en clair, le temps d'un appel.
@{
    ExcludeRules = @(
        # Set-LocalUser exige une SecureString : elle est construite depuis le code du jour.
        'PSAvoidUsingConvertToSecureStringWithPlainText',
        # Test-LocalCredential(User, Password) : PrincipalContext.ValidateCredentials n'accepte que des strings.
        'PSAvoidUsingUsernameAndPasswordParams'
    )
}
