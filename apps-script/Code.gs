const LABEL_NAME = 'A-analyser';

function onGmailMessageOpen(e) {
  const bouton = CardService.newTextButton()
    .setText('Analyser ce mail')
    .setOnClickAction(CardService.newAction().setFunctionName('demanderAnalyse'));
  return [CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader().setTitle('Analyse phishing'))
    .addSection(CardService.newCardSection()
      .addWidget(CardService.newTextParagraph().setText("Envoie ce mail à l'analyse n8n. Le verdict arrive par mail."))
      .addWidget(bouton))
    .build()];
}

function demanderAnalyse(e) {
  try {
    GmailApp.setCurrentMessageAccessToken(e.gmail.accessToken);
    const id = GmailApp.getMessageById(e.gmail.messageId).getId();
    const label = (Gmail.Users.Labels.list('me').labels || []).find(l => l.name === LABEL_NAME);
    if (!label) return notifier('Libellé « ' + LABEL_NAME + ' » introuvable dans Gmail.');
    Gmail.Users.Messages.modify({ addLabelIds: [label.id, 'UNREAD'] }, 'me', id);
    return notifier('Analyse demandée. Le verdict arrive par mail dans quelques minutes.');
  } catch (err) {
    return notifier('Erreur : ' + err.message);
  }
}

function notifier(texte) {
  return CardService.newActionResponseBuilder()
    .setNotification(CardService.newNotification().setText(texte))
    .build();
}
