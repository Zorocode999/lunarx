# LunarX

Plataforma de comunicação em tempo real.

## Estrutura de pastas (importante!)

```
LunarX/
├── server.js
├── package.json
├── package-lock.json
├── README.md
└── public/
    └── index.html      ← DEVE estar dentro de public/
```

## Como iniciar

### 1. Instalar dependências
```
npm install
```

### 2. Iniciar o servidor
```
npm start
```

Acesse: http://localhost:3000

### Modo desenvolvimento (reinicia ao salvar)
```
npm run dev
```

## Configurações opcionais (variáveis de ambiente)

| Variável     | Padrão                           | O que faz                        |
|--------------|----------------------------------|----------------------------------|
| PORT         | 3000                             | Porta do servidor                |
| JWT_SECRET   | lunarx_secret_change_in_production | Chave de segurança dos tokens  |
| ADMIN_PASS   | lunarx_admin_2024                | Senha do painel admin            |

### Exemplo (Windows PowerShell):
```
$env:PORT="8080"; $env:ADMIN_PASS="minhasenha"; npm start
```

### Exemplo (Linux / macOS):
```
PORT=8080 ADMIN_PASS=minhasenha npm start
```

## Painel Administrativo

1. Faça login no app
2. Pressione **F2 três vezes** rapidamente
3. Digite a senha admin (padrão: `lunarx_admin_2024`)

## Encerrando

Pressione **Ctrl + C** no terminal. Os dados são salvos automaticamente.
