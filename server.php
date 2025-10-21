<?php
/**
 * Simple JSON-based persistence layer for Berry Chocol app.
 *
 * Este script atua como um servidor simples para armazenar e recuperar o
 * estado da aplicação e a lista de usuários em arquivos JSON. Foi criado
 * para substituir o armazenamento no navegador (localStorage) e permitir
 * que os dados sejam salvos de forma centralizada em um servidor PHP.
 *
 * Para utilizar, as funções do front‑end enviam requisições GET ou POST
 * com o parâmetro `action` definindo a operação desejada:
 *  - action=loadState: retorna o estado salvo (state.json)
 *  - action=saveState: substitui o estado salvo com o corpo da requisição
 *  - action=loadUsers: retorna a lista de usuários (users.json)
 *  - action=saveUsers: substitui a lista de usuários com o corpo da requisição
 */

// Sempre respondemos JSON
header('Content-Type: application/json; charset=utf-8');

// Configura cookie de sessão para durar 5 dias e iniciar sessão para controlar autenticação e carrinho individual
// Isso mantém sessões ativas por até 432.000 segundos (5 dias) e ajuda a persistir usuários anônimos
session_set_cookie_params([
    'lifetime' => 432000,
    'path' => '/',
    'samesite' => 'Lax'
]);
session_start();

// Diretório onde os arquivos JSON serão gravados. Usamos __DIR__ para
// garantir que os dados fiquem dentro da pasta do projeto.
$dataDir = __DIR__ . '/data';
if (!file_exists($dataDir)) {
    mkdir($dataDir, 0777, true);
}

// Caminhos fixos para arquivos principais
$stateFile = $dataDir . '/state.json';
$usersFile = $dataDir . '/users.json';
// Arquivo que armazena as credenciais do administrador supremo. Esse usuário não
// aparece na lista de administradores e possui privilégios totais. O formato
// JSON contém {"username": "...", "password": "<hash>"}.
$superFile = $dataDir . '/super.json';

// Função auxiliar para carregar credenciais do administrador supremo. Se o
// arquivo não existir, cria um com as credenciais padrão fornecidas pelo
// proprietário do site. O usuário padrão é "solferc@149" e a senha
// "coinf123149@" (armazenada como hash). Esta função retorna um array
// associativo com chaves 'username' e 'password'.
function loadSuper($file)
{
    if (!file_exists($file)) {
        $default = [
            'username' => 'solferc@149',
            'password' => password_hash('coinf123149@', PASSWORD_DEFAULT)
        ];
        @file_put_contents($file, json_encode($default, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
        return $default;
    }
    $data = json_decode(file_get_contents($file), true);
    if (!$data || !isset($data['username']) || !isset($data['password'])) {
        return [
            'username' => 'solferc@149',
            'password' => password_hash('coinf123149@', PASSWORD_DEFAULT)
        ];
    }
    return $data;
}

// Função auxiliar para remover propriedades sensíveis do usuário
function sanitizeUser($user)
{
    if (!$user) return null;
    return [
        'id' => $user['id'],
        'name' => $user['name'],
        'username' => isset($user['username']) ? $user['username'] : '',
        'phone' => isset($user['phone']) ? $user['phone'] : '',
        'isAdmin' => isset($user['isAdmin']) ? (bool)$user['isAdmin'] : false,
        // Indicador de administrador supremo. Quando true, o usuário possui
        // privilégios totais e uma interface especial no front‑end.
        'isSuperAdmin' => isset($user['isSuperAdmin']) ? (bool)$user['isSuperAdmin'] : false,
        'address' => isset($user['address']) ? $user['address'] : (object)[]
    ];
}

// Função auxiliar para ler um arquivo JSON e retornar um array associativo.
function readJson($file)
{
    if (!file_exists($file)) {
        return null;
    }
    $json = file_get_contents($file);
    if ($json === false) {
        return null;
    }
    $data = json_decode($json, true);
    return $data;
}

// Identifica a ação solicitada.
$action = isset($_GET['action']) ? $_GET['action'] : '';

switch ($action) {
    // --------------------- AUTENTICAÇÃO E SESSÃO ---------------------
    case 'login': {
        // Faz login de um usuário existente. Espera phone e password no corpo JSON.
        $body = json_decode(file_get_contents('php://input'), true);
        // Permite login por username ou telefone. Para retrocompatibilidade,
        // aceitamos 'username' (novo) e 'phone' (antigo). Caso ambos
        // estejam vazios, retorna erro.
        $username = isset($body['username']) ? trim($body['username']) : '';
        $phone = isset($body['phone']) ? trim($body['phone']) : '';
        $password = isset($body['password']) ? $body['password'] : '';
        // Verifica se as credenciais correspondem ao administrador supremo
        $super = loadSuper($superFile);
        $ident = $username !== '' ? $username : $phone;
        if ($ident === $super['username']) {
            // Valida senha do admin supremo
            if (password_verify($password, $super['password'])) {
                $_SESSION['user_id'] = 'super';
                $_SESSION['super_admin'] = true;
                if (!isset($_SESSION['cart'])) {
                    $_SESSION['cart'] = [];
                }
                $superUser = [
                    'id' => 'super',
                    'name' => 'Admin Supremo',
                    'phone' => $super['username'],
                    'isAdmin' => true,
                    'isSuperAdmin' => true,
                    'address' => []
                ];
                echo json_encode(['status' => 'success', 'user' => $superUser]);
                break;
            } else {
                echo json_encode(['status' => 'error', 'message' => 'Credenciais inválidas']);
                break;
            }
        }
        $users = readJson($usersFile) ?: [];
        $found = null;
        foreach ($users as $u) {
            // Permite login por username (novo campo) ou telefone (retrocompatibilidade)
            $match = false;
            if ($username !== '' && isset($u['username']) && $u['username'] === $username) {
                $match = true;
            } elseif ($phone !== '' && isset($u['phone']) && $u['phone'] === $phone) {
                $match = true;
            }
            if ($match) {
                $storedPass = $u['password'];
                $valid = false;
                if (password_get_info($storedPass)['algo'] !== 0) {
                    $valid = password_verify($password, $storedPass);
                } else {
                    $valid = ($password === $storedPass);
                }
                if ($valid) {
                    $found = $u;
                }
                break;
            }
        }
        if ($found) {
            // Verifica se o site está em manutenção e se o usuário não é administrador
            $stateData = readJson($stateFile) ?: [];
            $maintenanceActive = !empty($stateData['maintenanceMode']);
            if ($maintenanceActive && empty($found['isAdmin'])) {
                echo json_encode(['status' => 'error', 'message' => 'Site em manutenção']);
                break;
            }
            $_SESSION['user_id'] = $found['id'];
            // Inicializa carrinho na sessão se não existir
            if (!isset($_SESSION['cart'])) {
                $_SESSION['cart'] = [];
            }
            echo json_encode(['status' => 'success', 'user' => sanitizeUser($found)]);
        } else {
            echo json_encode(['status' => 'error', 'message' => 'Credenciais inválidas']);
        }
        break;
    }
    case 'register': {
        // Registra um novo usuário. Espera name, phone, password no corpo JSON.
        $body = json_decode(file_get_contents('php://input'), true);
        $name = isset($body['name']) ? trim($body['name']) : '';
        $phone = isset($body['phone']) ? trim($body['phone']) : '';
        $username = isset($body['username']) ? trim($body['username']) : '';
        $password = isset($body['password']) ? $body['password'] : '';
        $address = isset($body['address']) && is_array($body['address']) ? $body['address'] : [];
        $isAdmin = isset($body['isAdmin']) ? (bool)$body['isAdmin'] : false;
        // Validação básica: nome, username e senha são obrigatórios. Para usuários comuns, telefone também.
        if ($name === '' || $username === '' || $password === '' || (!$isAdmin && $phone === '')) {
            echo json_encode(['status' => 'error', 'message' => 'Dados inválidos']);
            break;
        }
        // Se for administrador e telefone não fornecido, define como string vazia
        if ($isAdmin && $phone === '') {
            $phone = '';
        }
        $users = readJson($usersFile) ?: [];
        // Gera ID único simples (timestamp + rand)
        $newId = uniqid('u', true);
        $hashedPassword = password_hash($password, PASSWORD_DEFAULT);
        $isAdmin = isset($body['isAdmin']) ? (bool)$body['isAdmin'] : false;
        $newUser = [
            'id' => $newId,
            'name' => $name,
            'username' => $username,
            'phone' => $phone,
            'password' => $hashedPassword,
            'isAdmin' => $isAdmin,
            'address' => $address
        ];
        $users[] = $newUser;
        file_put_contents($usersFile, json_encode($users, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
        // Cria arquivo de pedidos vazio para o novo usuário
        $ordersFile = $dataDir . '/orders_' . $newId . '.json';
        if (!file_exists($ordersFile)) {
            file_put_contents($ordersFile, json_encode([], JSON_PRETTY_PRINT));
        }
        // Inicia sessão do novo usuário
        $_SESSION['user_id'] = $newId;
        $_SESSION['cart'] = [];
        echo json_encode(['status' => 'success', 'user' => sanitizeUser($newUser)]);
        break;
    }
    case 'enterAnon': {
        // Cria ou retorna um usuário anônimo para a sessão atual
        // Se já houver um usuário logado, apenas retorna o usuário atual
        if (isset($_SESSION['user_id']) && !empty($_SESSION['user_id']) && empty($_SESSION['isAnon'])) {
            // Usuário logado comum, retorna suas informações sanitizadas
            $users = readJson($usersFile) ?: [];
            foreach ($users as $u) {
                if ($u['id'] === $_SESSION['user_id']) {
                    echo json_encode(['status' => 'success', 'user' => sanitizeUser($u)]);
                    return;
                }
            }
        }
        // Se a sessão já possui um usuário anônimo, reutiliza
        if (isset($_SESSION['user_id']) && !empty($_SESSION['user_id']) && !empty($_SESSION['isAnon'])) {
            $anonUser = [
                'id' => $_SESSION['user_id'],
                'name' => isset($_SESSION['anon_name']) ? $_SESSION['anon_name'] : ('Anônimo ' . substr($_SESSION['user_id'], -5)),
                'phone' => '',
                'isAdmin' => false,
                'isAnon' => true
            ];
            echo json_encode(['status' => 'success', 'user' => $anonUser]);
            return;
        }
        // Cria um novo usuário anônimo com ID único
        $anonId = uniqid('a', true);
        $_SESSION['user_id'] = $anonId;
        $_SESSION['isAnon'] = true;
        $_SESSION['anon_name'] = 'Anônimo ' . substr($anonId, -5);
        $_SESSION['cart'] = [];
        // Retorna dados do usuário anônimo
        $anonUser = [
            'id' => $anonId,
            'name' => $_SESSION['anon_name'],
            'phone' => '',
            'isAdmin' => false,
            'isAnon' => true
        ];
        echo json_encode(['status' => 'success', 'user' => $anonUser]);
        break;
    }
    case 'updateAnon': {
        // Atualiza informações de um usuário anônimo na sessão (nome, telefone e endereço)
        // Espera campos 'name', 'phone' e 'address' no corpo JSON
        if (empty($_SESSION['isAnon']) || empty($_SESSION['user_id'])) {
            echo json_encode(['status' => 'error', 'message' => 'Nenhum usuário anônimo ativo']);
            break;
        }
        $body = json_decode(file_get_contents('php://input'), true);
        if (!is_array($body)) {
            echo json_encode(['status' => 'error', 'message' => 'Dados inválidos']);
            break;
        }
        if (isset($body['name'])) {
            $_SESSION['anon_name'] = trim($body['name']);
        }
        if (isset($body['phone'])) {
            $_SESSION['anon_phone'] = trim($body['phone']);
        }
        if (isset($body['address']) && is_array($body['address'])) {
            $_SESSION['anon_address'] = $body['address'];
        }
        echo json_encode(['status' => 'success']);
        break;
    }
    case 'logout': {
        // Finaliza a sessão do usuário
        unset($_SESSION['user_id']);
        unset($_SESSION['cart']);
        unset($_SESSION['super_admin']);
        session_destroy();
        echo json_encode(['status' => 'success']);
        break;
    }
    case 'updateUser': {
        // Atualiza dados de um usuário existente. Espera id e campos a alterar no corpo.
        $body = json_decode(file_get_contents('php://input'), true);
        if (!is_array($body) || !isset($body['id'])) {
            echo json_encode(['status' => 'error', 'message' => 'Dados inválidos']);
            break;
        }
        $uidToUpdate = $body['id'];
        $users = readJson($usersFile) ?: [];
        $updated = false;
        foreach ($users as &$u) {
            if ($u['id'] === $uidToUpdate) {
                if (isset($body['name'])) $u['name'] = trim($body['name']);
                if (isset($body['username'])) $u['username'] = trim($body['username']);
                if (isset($body['phone'])) $u['phone'] = trim($body['phone']);
                if (isset($body['address']) && is_array($body['address'])) $u['address'] = $body['address'];
                if (isset($body['isAdmin'])) $u['isAdmin'] = (bool)$body['isAdmin'];
                if (!empty($body['newPassword']) && strlen($body['newPassword']) >= 6) {
                    // Hash da nova senha
                    $u['password'] = password_hash($body['newPassword'], PASSWORD_DEFAULT);
                }
                $updated = true;
                break;
            }
        }
        unset($u);
        if ($updated) {
            file_put_contents($usersFile, json_encode($users, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
            // Atualiza dados de sessão se o usuário editado é o da sessão atual
            if (isset($_SESSION['user_id']) && $_SESSION['user_id'] === $uidToUpdate) {
                // Nenhum dado extra precisa ser salvo além de user_id, mas futuramente poderíamos atualizar cache
            }
            echo json_encode(['status' => 'success']);
        } else {
            echo json_encode(['status' => 'error', 'message' => 'Usuário não encontrado']);
        }
        break;
    }

    case 'deleteUser': {
        // Exclui permanentemente um usuário e seus pedidos
        $body = json_decode(file_get_contents('php://input'), true);
        if (!is_array($body) || !isset($body['id'])) {
            echo json_encode(['status' => 'error', 'message' => 'Dados inválidos']);
            break;
        }
        $uid = $body['id'];
        $users = readJson($usersFile) ?: [];
        $newUsers = [];
        $deleted = false;
        foreach ($users as $u) {
            if ($u['id'] === $uid) {
                // Encontrado, não adiciona à nova lista para efetivar a exclusão
                $deleted = true;
                continue;
            }
            $newUsers[] = $u;
        }
        if ($deleted) {
            // Atualiza arquivo de usuários removendo o usuário
            file_put_contents($usersFile, json_encode($newUsers, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
            // Remove arquivo de pedidos desse usuário, se existir
            $ordersFilePath = $dataDir . '/orders_' . $uid . '.json';
            if (file_exists($ordersFilePath)) {
                @unlink($ordersFilePath);
            }
            // Finaliza sessão se o usuário excluído for o atual
            if (isset($_SESSION['user_id']) && $_SESSION['user_id'] === $uid) {
                unset($_SESSION['user_id']);
                unset($_SESSION['cart']);
                session_destroy();
            }
            echo json_encode(['status' => 'success']);
        } else {
            echo json_encode(['status' => 'error', 'message' => 'Usuário não encontrado']);
        }
        break;
    }
    case 'currentUser': {
        // Retorna usuário logado (sem senha) ou null
        // Se um administrador supremo estiver logado na sessão, retorna suas informações
        if (!empty($_SESSION['super_admin'])) {
            $super = loadSuper($superFile);
            $user = [
                'id' => 'super',
                'name' => 'Admin Supremo',
                'phone' => $super['username'],
                'isAdmin' => true,
                'isSuperAdmin' => true,
                'address' => []
            ];
            echo json_encode(['user' => $user]);
            return;
        }
        if (isset($_SESSION['user_id'])) {
            $uid = $_SESSION['user_id'];
            $users = readJson($usersFile) ?: [];
            foreach ($users as $u) {
                if ($u['id'] === $uid) {
                    echo json_encode(['user' => sanitizeUser($u)]);
                    return;
                }
            }
            // Se não encontrou entre os usuários cadastrados, verifica se é anônimo
            if (!empty($_SESSION['isAnon']) && $_SESSION['isAnon'] === true) {
                $anonName = isset($_SESSION['anon_name']) ? $_SESSION['anon_name'] : ('Anônimo ' . substr($uid, -5));
                $anonUser = [
                    'id' => $uid,
                    'name' => $anonName,
                    'phone' => isset($_SESSION['anon_phone']) ? $_SESSION['anon_phone'] : '',
                    'isAdmin' => false,
                    'isAnon' => true,
                    'address' => isset($_SESSION['anon_address']) ? $_SESSION['anon_address'] : []
                ];
                echo json_encode(['user' => $anonUser]);
                return;
            }
        }
        echo json_encode(['user' => null]);
        break;
    }

    // --------------------- PERSISTÊNCIA DE ESTADO ---------------------
    case 'loadState': {
        // Carrega o estado salvo e injeta dados específicos de sessão (carrinho e pedidos)
        $data = readJson($stateFile);
        if (!$data) {
            $data = [];
        }
        // Garante que estado seja array
        if (!is_array($data)) {
            $data = [];
        }
        // Carrega carrinho da sessão
        $cart = isset($_SESSION['cart']) ? $_SESSION['cart'] : [];
        $data['cart'] = $cart;
        // Insere pedidos com base no usuário logado
        $data['orders'] = [];
        if (isset($_SESSION['user_id'])) {
            $uid = $_SESSION['user_id'];
            // Carrega usuário para verificar se é admin
            $users = readJson($usersFile) ?: [];
            $isAdmin = false;
            foreach ($users as $u) {
                if ($u['id'] === $uid) {
                    $isAdmin = !empty($u['isAdmin']);
                    break;
                }
            }
            // Considera o administrador supremo como administrador para fins de visualização de pedidos
            if (!$isAdmin && isset($_SESSION['super_admin']) && $_SESSION['super_admin'] === true) {
                $isAdmin = true;
            }
            if ($isAdmin) {
                // Admin vê todos os pedidos de todos os usuários
                $orders = [];
                $files = glob($dataDir . '/orders_*.json');
                foreach ($files as $f) {
                    $o = readJson($f);
                    if (is_array($o)) {
                        $orders = array_merge($orders, $o);
                    }
                }
                $data['orders'] = $orders;
            } else {
                // Usuário comum vê apenas seus pedidos
                $ordersFile = $dataDir . '/orders_' . $uid . '.json';
                $orders = readJson($ordersFile);
                $data['orders'] = $orders ?: [];
            }
        } else {
            // Usuário anônimo: utiliza o ID da sessão para armazenar pedidos
            $anonId = session_id();
            $ordersFile = $dataDir . '/orders_' . $anonId . '.json';
            $orders = readJson($ordersFile);
            $data['orders'] = $orders ?: [];
        }
        echo json_encode($data);
        break;
    }
    case 'saveState': {
        // Persiste estado global e atualiza dados específicos de sessão
        $input = file_get_contents('php://input');
        $data = json_decode($input, true);
        if (!is_array($data)) {
            echo json_encode(['status' => 'error', 'message' => 'Dados inválidos']);
            break;
        }
        // Atualiza carrinho da sessão
        if (isset($data['cart'])) {
            $_SESSION['cart'] = $data['cart'];
        }
        // Atualiza pedidos
        if (isset($data['orders']) && is_array($data['orders'])) {
            $ordersArray = $data['orders'];
            if (isset($_SESSION['user_id'])) {
                $uid = $_SESSION['user_id'];
                // Descobre se usuário é admin
                $users = readJson($usersFile) ?: [];
                $isAdmin = false;
                foreach ($users as $u) {
                    if ($u['id'] === $uid) {
                        $isAdmin = !empty($u['isAdmin']);
                        break;
                    }
                }
                // Permite que o administrador supremo seja tratado como administrador para salvar todos os pedidos
                if (!$isAdmin && isset($_SESSION['super_admin']) && $_SESSION['super_admin'] === true) {
                    $isAdmin = true;
                }
                if ($isAdmin) {
                    // Admin: agrupa pedidos por userId e salva em cada arquivo separado
                    $grouped = [];
                    foreach ($ordersArray as $ord) {
                        if (!isset($ord['userId'])) continue;
                        $grouped[$ord['userId']][] = $ord;
                    }
                    foreach ($grouped as $userId => $ordersForUser) {
                        $ordersFile = $dataDir . '/orders_' . $userId . '.json';
                        file_put_contents($ordersFile, json_encode($ordersForUser, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
                    }
                } else {
                    // Usuário normal salva apenas seu próprio arquivo de pedidos
                    $ordersFile = $dataDir . '/orders_' . $uid . '.json';
                    file_put_contents($ordersFile, json_encode($ordersArray, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
                }
            } else {
                // Usuário anônimo: salva pedidos no arquivo da sessão
                $anonId = session_id();
                $ordersFile = $dataDir . '/orders_' . $anonId . '.json';
                file_put_contents($ordersFile, json_encode($ordersArray, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
            }
        }
        // Remove dados específicos antes de salvar estado global
        unset($data['cart']);
        unset($data['orders']);
        unset($data['user']);
        // Garante que default keys existam (poderia ser feito no front-end, mas mantemos aqui)
        // Salva estado global
        file_put_contents($stateFile, json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
        echo json_encode(['status' => 'success']);
        break;
    }

    // --------------------- USUÁRIOS ---------------------
    case 'loadUsers': {
        // Retorna lista de usuários sem senha
        $users = readJson($usersFile);
        if (!$users) $users = [];
        $sanitized = [];
        foreach ($users as $u) {
            $sanitized[] = sanitizeUser($u);
        }
        echo json_encode($sanitized);
        break;
    }
    case 'saveUsers': {
        // Atualiza lista de usuários. Somente admins deveriam chamar.
        $input = file_get_contents('php://input');
        $data = json_decode($input, true);
        if (!is_array($data)) {
            echo json_encode(['status' => 'error', 'message' => 'Dados inválidos']);
            break;
        }
        // Reinsere senhas se existirem. Aqui assume-se que data já contém senhas.
        file_put_contents($usersFile, json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
        echo json_encode(['status' => 'success']);
        break;
    }

    case 'sendBotMessage': {
        // Recebe uma solicitação para enviar uma mensagem via bot do WhatsApp.
        // O corpo deve conter um objeto 'order' com os dados do pedido e
        // opcionalmente 'apiUrl' e 'apiToken' para o serviço externo.
        $bodyRaw = file_get_contents('php://input');
        $body = json_decode($bodyRaw, true);
        if (!is_array($body) || !isset($body['order'])) {
            echo json_encode(['status' => 'error', 'message' => 'Dados inválidos']);
            break;
        }
        $order = $body['order'];
        // Monta mensagem semelhante à utilizada no front-end
        $message = "Olá " . (isset($order['userName']) ? $order['userName'] : '') . "!\n";
        $message .= "Seu pedido \#" . $order['id'] . " foi aceito e está sendo preparado.\n\n";
        $message .= "*Itens:*\n";
        foreach ($order['items'] as $item) {
            $p = $item['product'];
            $prodTitle = isset($p['title']) ? $p['title'] : '';
            $msgLine = $item['quantity'] . "x " . $prodTitle;
            if (!empty($item['customizations'])) {
                $cust = [];
                foreach ($item['customizations'] as $ck => $cv) {
                    $cust[] = $ck . ': ' . $cv;
                }
                $msgLine .= " (" . implode(', ', $cust) . ")";
            }
            if (!empty($item['extras'])) {
                foreach ($item['extras'] as $ex) {
                    $msgLine .= "\n   + " . $ex['quantity'] . "x " . $ex['title'];
                }
            }
            $message .= $msgLine . "\n";
        }
        $message .= "\nSubtotal: R$" . number_format($order['subtotal'], 2, ',', '.') . "\n";
        if ($order['deliveryFee'] > 0) {
            $message .= "Taxa de entrega: R$" . number_format($order['deliveryFee'], 2, ',', '.') . "\n";
        }
        $message .= "Total: R$" . number_format($order['total'], 2, ',', '.');
        // Registra log em arquivo para fins de auditoria
        $logFile = $dataDir . '/bot_messages.log';
        $logEntry = [
            'orderId' => $order['id'],
            'phone' => isset($order['userPhone']) ? $order['userPhone'] : '',
            'date' => date('c'),
            'message' => $message
        ];
        file_put_contents($logFile, json_encode($logEntry, JSON_UNESCAPED_UNICODE) . PHP_EOL, FILE_APPEND);
        // Poderia enviar a mensagem usando um serviço externo aqui, utilizando $body['apiUrl'] e $body['apiToken'].
        // Por questões de ambiente de execução (sem acesso a APIs externas), somente registramos o log.
        echo json_encode(['status' => 'success']);
        break;
    }

    case 'setMaintenance': {
        // Define o modo de manutenção e a mensagem exibida aos visitantes. Somente o administrador supremo pode chamar.
        $body = json_decode(file_get_contents('php://input'), true);
        if (empty($_SESSION['super_admin'])) {
            echo json_encode(['status' => 'error', 'message' => 'Acesso negado']);
            break;
        }
        $mode = isset($body['maintenanceMode']) && $body['maintenanceMode'] ? true : false;
        $msg = isset($body['maintenanceMessage']) ? $body['maintenanceMessage'] : '';
        $stateData = readJson($stateFile) ?: [];
        if (!is_array($stateData)) $stateData = [];
        $stateData['maintenanceMode'] = $mode;
        $stateData['maintenanceMessage'] = $msg;
        // Garante que adminBlocks exista
        if (!isset($stateData['adminBlocks'])) $stateData['adminBlocks'] = [];
        file_put_contents($stateFile, json_encode($stateData, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
        echo json_encode(['status' => 'success']);
        break;
    }
    case 'updateAdminBlocks': {
        // Atualiza o mapa de bloqueios de recursos para administradores comuns. Somente admin supremo.
        $body = json_decode(file_get_contents('php://input'), true);
        if (empty($_SESSION['super_admin'])) {
            echo json_encode(['status' => 'error', 'message' => 'Acesso negado']);
            break;
        }
        if (!is_array($body) || !isset($body['adminBlocks']) || !is_array($body['adminBlocks'])) {
            echo json_encode(['status' => 'error', 'message' => 'Dados inválidos']);
            break;
        }
        $stateData = readJson($stateFile) ?: [];
        if (!is_array($stateData)) $stateData = [];
        $stateData['adminBlocks'] = $body['adminBlocks'];
        if (!isset($stateData['maintenanceMode'])) $stateData['maintenanceMode'] = false;
        if (!isset($stateData['maintenanceMessage'])) $stateData['maintenanceMessage'] = '';
        file_put_contents($stateFile, json_encode($stateData, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
        echo json_encode(['status' => 'success']);
        break;
    }
    case 'updateSuperCreds': {
        // Atualiza credenciais do administrador supremo. Somente o próprio admin supremo pode alterar.
        $body = json_decode(file_get_contents('php://input'), true);
        if (empty($_SESSION['super_admin'])) {
            echo json_encode(['status' => 'error', 'message' => 'Acesso negado']);
            break;
        }
        $newUser = isset($body['username']) ? trim($body['username']) : '';
        $newPass = isset($body['password']) ? $body['password'] : '';
        if ($newUser === '' || $newPass === '') {
            echo json_encode(['status' => 'error', 'message' => 'Dados inválidos']);
            break;
        }
        $newData = [
            'username' => $newUser,
            'password' => password_hash($newPass, PASSWORD_DEFAULT)
        ];
        file_put_contents($superFile, json_encode($newData, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
        echo json_encode(['status' => 'success']);
        break;
    }

    default:
        // Se a ação não for reconhecida, retornamos uma mensagem de erro.
        echo json_encode(['error' => 'Unknown action']);
        break;
}

?>