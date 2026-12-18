/* Chaveiro Digital — motor de análise 100% no navegador.
 *
 * Porte fiel de app/analise.py + app/base_local.py (Python/FastAPI) para
 * JavaScript, para a versão web (Vercel) manter a promessa do projeto:
 * a senha NÃO sai da máquina. Aqui não existe fetch, XHR nem beacon —
 * a análise, a comparação por hash SHA-256 (WebCrypto) e o gerador
 * (crypto.getRandomValues) rodam todos localmente, na aba do navegador.
 * O laudo devolvido tem exatamente o mesmo formato do motor Python e
 * nunca contém a senha nem fragmentos dela.
 */

export const COMPRIMENTO_MAXIMO = 256;

// Dicionário de palavras previsíveis (PT-BR/EN) — mesmo conteúdo do Python.
const PALAVRAS = ["senha", "password", "admin", "administrador", "usuario", "bemvindo", "welcome", "login", "brasil", "futebol", "flamengo", "corinthians", "palmeiras", "saopaulo", "gremio", "atletico", "cruzeiro", "botafogo", "amor", "teamo", "familia", "deus", "jesus", "felicidade", "saudade", "princesa", "princess", "gatinha", "gatinho", "cachorro", "chocolate", "cerveja", "praia", "empresa", "trabalho", "maria", "carlos", "pedro", "lucas", "gabriel", "rafael", "fernanda", "juliana", "camila", "vitoria", "monkey", "dragon", "football", "baseball", "sunshine", "master", "shadow", "superman", "batman", "starwars", "pokemon", "naruto", "secret", "freedom", "killer", "hunter", "charlie", "donald", "computer", "letmein", "iloveyou", "hello", "obrigado", "mudar", "trocar", "casa", "praia", "sol", "lua", "estrela", "coracao", "vida", "feliz", "anjo", "guerreiro", "campeao", "vencedor", "liberdade", "justica", "forca", "joao", "jose", "antonio", "francisco", "paulo", "marcos", "fernando", "rodrigo", "bruno", "felipe", "gustavo", "thiago", "vinicius", "leonardo", "eduardo", "roberto", "andre", "diego", "daniel", "marcelo", "fabio", "alexandre", "ricardo", "sergio", "renato", "claudio", "adriana", "patricia", "aline", "amanda", "bruna", "carla", "daniela", "tatiana", "vanessa", "priscila", "debora", "simone", "cristiane", "fabiana", "renata", "luciana", "mariana", "beatriz", "larissa", "gabriela", "raquel", "viviane", "claudia", "sandra", "monica", "cristina", "regina", "fatima", "aparecida", "helena", "sonia", "marcia", "angela", "rosana", "silvia", "eliane", "caroline", "carolina", "victor", "vitor", "guilherme", "matheus", "mateus", "henrique", "caio", "igor", "kaique", "ryan", "enzo", "arthur", "nascimento", "aniversario", "casamento", "namoro", "escola", "faculdade", "dinheiro", "sucesso", "guerreiro", "campeao"];

// Palavras para a frase-senha do gerador (sem acento, para digitar fácil).
const PALAVRAS_FRASE = ["cavalo", "bateria", "grampeador", "janela", "rio", "montanha", "cafe", "livro", "ponte", "farol", "tijolo", "nuvem", "vento", "pedra", "folha", "trilho", "mercado", "oficina", "quintal", "telhado", "escada", "chave", "cadeado", "mochila", "bicicleta", "onibus", "praca", "feira", "padaria", "violao", "tambor", "flauta", "pintura", "quadro", "espelho", "cortina", "tapete", "cadeira", "mesa", "fogao", "geladeira", "quarto", "varanda", "jardim", "arvore", "floresta", "deserto", "oceano", "ilha", "vulcao", "geleira", "caverna", "cachoeira", "lagoa", "campo", "estrada", "tunel", "castelo", "torre", "muralha", "porto", "navio", "vela", "ancora", "bussola", "mapa", "tesouro", "moeda", "diamante", "cristal", "prata", "bronze", "ferro", "madeira", "vidro", "papel", "tinta", "caneta", "caderno", "envelope", "carimbo", "etiqueta", "ficha", "arquivo", "gaveta", "prateleira", "balcao", "vitrine", "letreiro", "sino"];

const FILEIRAS_TECLADO = [
  "1234567890",
  "qwertyuiop",
  "asdfghjkl",
  "zxcvbnm",
  // colunas/diagonais clássicas
  "1qaz", "2wsx", "3edc", "4rfv", "5tgb", "6yhn", "7ujm",
  "qazwsx", "wsxedc", "1q2w3e", "qweasd", "asdzxc",
];

const LEET = {
  "@": "a", "4": "a", "8": "b", "3": "e", "6": "g", "1": "i", "!": "i",
  "0": "o", "5": "s", "$": "s", "7": "t", "2": "z",
};

const CENARIOS_QUEBRA = [
  {
    codigo: "online_com_limite",
    rotulo: "Online, com limite de tentativas",
    descricao: "Site que bloqueia/limita após erros (ex.: 100 tentativas/hora).",
    tentativas_por_segundo: 100 / 3600,
  },
  {
    codigo: "online_sem_limite",
    rotulo: "Online, sem limite efetivo",
    descricao: "Site sem bloqueio, atacado em ritmo moderado (10/s).",
    tentativas_por_segundo: 10,
  },
  {
    codigo: "offline_hash_lento",
    rotulo: "Offline, hash lento (bcrypt/argon2)",
    descricao: "Base vazada com hash bem feito, GPU dedicada (~10 mil/s).",
    tentativas_por_segundo: 10000,
  },
  {
    codigo: "offline_hash_rapido",
    rotulo: "Offline, hash rápido (MD5/SHA-1)",
    descricao: "Base vazada com hash rápido, GPU moderna (~10 bilhões/s).",
    tentativas_por_segundo: 10000000000,
  },
];

/* Base local demonstrativa: só os SHA-256 das senhas comuns clássicas,
   os mesmos 141 hashes de app/base_local.py. Os textos puros não ficam
   no código. Não estar aqui NÃO prova que a senha nunca vazou. */
const HASHES_SENHAS_COMUNS = new Set(["000c285457fc971f862a79b786476c78812c8897063c6fa9c045f579a3b2d63f", "0048a973df331dcc6fa69755734c1956f94f9183922e577dcfb808f7a7d496a9", "01621148306fc8fb7c2b95eeb5c37e375f90db53cf8313ea87c9c34c05b7e0e5", "03ac674216f3e15c761ee1a5e255f067953623c8b388b4459e13f978d7c846f4", "04e77bf8f95cb3e1a36a59d1e93857c411930db646b46c218a0352e432023cf2", "04f8996da763b7a969b1028ee3007569eaf3a635486ddab211d512c85b9df8fb", "059a00192592d5444bc0caad7203f98b506332e2cf7abb35d684ea9bf7c18f08", "094dacfa4ae26448b7e7fdb6bf45b639ea9c9de2f942aa42310305f0657f9c61", "0b14d501a594442a01c6859541bcb3e8164d183d32937b851835442f69d5c94e", "0bb09d80600eec3eb9d7793a6f859bedde2a2d83899b70bd78e961ed674b32f4", "0df2b318462f5a520d9afa4cc3de851e08302a52ebf0b9789a13132f34e2ab3a", "13b1f7ec5beaefc781e43a3b344371cd49923a8a05edd71844b92f56f6a08d38", "14d002066c4c378ecd98a0c27e8ad08a09fa2f4500ac3a40c268b3691630fe76", "1532e76dbe9d43d0dea98c331ca5ae8a65c5e8e8b99d3e2a42ae989356f6242a", "15e2b0d3c33891ebb0f1ef609ec419420c20e320ce94c65fbc8c3312448eb225", "1915ca2249ce092eed2693a509e95ed253851900d4a6dbbb30fd222c0d344fb4", "1c8bfe8f801d79745c4631d09fff36c82aa37fc4cce4fc946683d7b336b63032", "1dc1f7a9b0de2a48a6236a94002c9283318f84f31415d71b298cb3eb4d3473d1", "1df1854015e31ca286d015345eaff29a6c6073f70984a3a746823d4cac16b075", "1ff5a3b43717a277aea898a468e0011ab18e0941417bee427e7afed02fb33de0", "203b70b5ae883932161bbd0bded9357e763e63afce98b16230be33f0b94c2cc5", "240be518fabd2724ddb6f04eeb1da5967448d7e831c08c8fa822809f74c720a9", "2702cb34ee041711b9df0c67a8d5c9de02110c80e3fc966ba8341456dbc9ef2b", "27cc6994fc1c01ce6659c6bddca9b69c4c6a9418065e612c69d110b3f7b11f8a", "280d44ab1e9f79b5cce2dd4f58f5fe91f0fbacdac9f7447dffc318ceb79f2d02", "2ac4296d076e4eb78c93b887d6b1180d4aecb09d9a0c0700a35689e4953e8f08", "2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b", "2c70dfbc967bd610fc7fbc6dfef0708a99d6be1fc44be3dffa47f0dde132442b", "307ca7a62478d2e67ccf1319d291ad8d3efff0971dc326bbe225fa8d880fb165", "37a8eec1ce19687d132fe29051dca629d164e2c4958ba141d5f4133a33f0688f", "3ea87a56da3844b420ec2925ae922bc731ec16a4fc44dcbeafdad49b0e61d39c", "3fc9b36d48613cd3e9a597bb72ab2330f3fd178a44e5e0850b51f573515a2297", "4138cfbc5d36f31e8ae09ef4044bb88c0c9c6f289a6a1c27b335a99d1d8dc86f", "4194d1706ed1f408d5e02d672777019f4d5385c766a8c6ca8acba3167d36a7b9", "428821350e9691491f616b754cd8315fb86d797ab35d843479e732ef90665324", "444ba6334999e53e7c7732d155d3e193646abb96c9c19b1223659f839e08dc62", "45643fcbe9784d3dc2b519d529bc395a7f3b5a858ae05a23e475d84121e53622", "461d7a1b4cd6f184844f52f43c445cb42b793971862935516816ab5d220db918", "4813494d137e1631bba301d5acab6e7bb7aa74ce1185d456565ef51d737677b2", "481f6cc0511143ccdd7e2d1b1b94faf0a700a8b49cd13922a70b5ae28acaa8c5", "4f9f10b304cfe9b2b11fcb1387f694e18f08ea358c7e9f567434d3ad6cbd7fc4", "5364f2f2fc4f54e9d47ad29cfb08ef430c8153394bf2a0dff5cbe77a0ffef861", "55a5e9e78207b4df8699d60886fa070079463547b095d1a05bc719bb4e6cd251", "5994471abb01112afcc18159f6cc74b4f511b99806da59b3caf5a9c173cacfc5", "5c80565db6f29da0b01aa12522c37b32f121cbe47a861ef7f006cb22922dffa1", "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8", "615ed7fb1504b0c724a296d7a69e6c7b2f9ea2c57c1d8206c5afdf392ebdfd25", "626e3c805e77eeb472c42c6be607be2af7ac5c08fd7050f278e0330fe81abf57", "63640264849a87c90356129d99ea165e37aa5fabc1fea46906df1a7ca50db492", "6382deaf1f5dc6e792b76db4a4a7bf2ba468884e000b25e7928e621e27fb23cb", "6460662e217c7a9f899208dd70a2c28abdea42f128666a9b78e6c0c064846493", "649a507b53359ecd0e0d662ad4261bfe255ec06b40f0dbb7ac74818d9e93dd19", "65e84be33532fb784c48129675f9eff3a682b27168c0ea744b2cf58ee02337c5", "669999d651b8803ae05ff96b84ad6e4db62bb5ab47fda1e57ce3c923bdcb35d0", "67140e6b6e5443600fecde357a7d808a5e2e28f4554e8957c0ea553d595c1f14", "69b8d3dee5068ecc1fc97b540e664abd02364f9c383c4bc3ae43fa466e3be4cd", "6ca13d52ca70c883e0f0bb101e425a89e8624de51db2d2392593af6a84118090", "6e10390574fe7533cfba438efa0484fec1656ead774ed324f84f943c53e9c1e6", "72ab994fa2eb426c051ef59cad617750bfe06d7cf6311285ff79c19c32afd236", "73cd1b16c4fb83061ad18a0b29b9643a68d4640075a466dc9e51682f84a847f5", "7499aced43869b27f505701e4edc737f0cc346add1240d4ba86fbfa251e0fc35", "74fca0325b5fdb3a34badb40a2581cfbd5344187e8d3432952a5abc0929c1246", "7526eb268e0fc7edb0b21e465f3ca0c3e25863681a5caa4d57aed7f918a132a6", "79063e8037fff16d297a1fe65136f1251126cddb2cc9870ecf8d653835538e85", "79809644a830ef92424a66227252b87bbdfb633a9dab18ba450c1b8d35665f20", "7b85175b455060e3237e925f023053ca9515e8682a83c8b09911c724a1f8b75f", "80f563ecc98a3145fc14237415b486396ec6be5e9826ccd0d6ff1686ef2ffc50", "846f6a76ffc111552f1c9ca3a06d989d0c9c9b79c4fc25ff67f6207be512955c", "84983c60f7daadc1cb8698621f802c0d9f9a3c3c295c810748fb048115c186ec", "85738f8f9a7f1b04b5329c590ebcb9e425925c6d0984089c43a022de4f19c281", "8681d505cb1b0344d0c7aa3c0e655c7e3a5add0f0960c1d142070a64cacab031", "8703db703721105f0658c6f6f474fa1e9cfce231df791d9247d4981ca835c7df", "88b1cca59060320e5e5662a7da636884eb7580f4dc7e22cfb6f88b8f99045a71", "8a9bcf1e51e812d0af8465a8dbcc9f741064bf0af3b3d08e6b0246437c19f7fb", "8bb0cf6eb9b17d0f7d22b456f121257dc1254e1f01665370476383ea776df414", "8c1cdb9cb4dbac6dbb6ebd118ec8f9523d22e4e4cb8cc9df5f7e1e499bba3c10", "8c6976e5b5410415bde908bd4dee15dfb167a9c873fc4bb8a81f6f2ab448a918", "8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92", "8f0e2f76e22b43e2855189877e7dc1e1e7d98c226c95db247cd1d547928334a9", "8f7f2f7ccd3f2898cf4850905346e8fb333d00aac1c974f8f37326e068cf7b1e", "91b4d142823f7d20c5f08df69122de43f35f057a988d9619f6d3138485c9a203", "9250e222c4c71f0c58d4c54b50a880a312e9f9fed55d5c3aa0b0e860ded99165", "92c778ed016379a4bb64f46d261dee6575c054785204d7f8c8cef9b77c414aa6", "9359e255de4ac277a580b5ca6cfc10ed4ff4ba92c68ce0bc1038f7ecb54c0cd9", "94aec9fbed989ece189a7e172c9cf41669050495152bc4c1dbf2a38d7fd85627", "94edf28c6d6da38fd35d7ad53e485307f89fbeaf120485c8d17a43f323deee71", "96cae35ce8a9b0244178bf28e4966c2ce1b8385723a96a6b838858cdd6ca0a1e", "9a900403ac313ba27a1bc81f0932652b8020dac92c234d98fa0b06bf0040ecfd", "a01edad91c00abe7be5b72b5e36bf4ce3c6f26e8bce3340eba365642813ab8b6", "a075d17f3d453073853f813838c15b8023b8c487038436354fe599c3942e1f95", "a320480f534776bddb5cdb54b1e93d210a3c7d199e80a23c1b2178497b184c76", "a54e71f0e17f5aaf7946e66ab42cf3b1fd4e61d60581736c9f0eb1c3f794eb7c", "a5f3cf1c18f9174d01a6a13f0cc4fbec96f3d26dc1882e217001e36b6511bdc2", "a673e87911497f639bab03ad306d6bd56a6f36d3bcf5357197e1d6b740822f12", "a76b7f25b6ba5ec51bd9fa42f4143b63c2495996e783baa4d9f8459d314f6ad2", "a941a4c4fd0c01cddef61b8be963bf4c1e2b0811c037ce3f1835fddf6ef6c223", "a9c43be948c5cabd56ef2bacffb77cdaa5eec49dd5eb0cc4129cf3eda5f0e74c", "aa4c231348ed81024de144fdc13020a000d718eec0e7deb86ceb2158ce60bbb0", "aa97302150fce811425cd84537028a5afbe37e3f1362ad45a51d467e17afdc9c", "aab3fce96b5bdd7e4ba3d8253aeb036c7dd090ca4e43c56dd4f48fe5513b98e1", "ad1e10c7f2d809520c2191e442ed016ed7507debeaad03d061a97ec69dc2361e", "b0857a7c7d3178e44ca0d8836786ae18ee806f7625e589b98c5bad307813eaf6", "b08b0a5c8892079ef20854589792e05957f60ac9bea6e58b0320550d752a0bb3", "b20b0f63ce2ed361e8845d6bf2e59811aaa06ec96bcdb92f9bc0c5a25e83c9a6", "b7e94be513e96e8c45cd23d162275e5a12ebde9100a425c4ebcdd7fa4dcd897c", "b9dd960c1753459a78115d3cb845a57d924b6877e805b08bd01086ccdf34433c", "ba723435a66e490530c3efdfeac868e06fde6e35dcc43fa8528fb1b2c9411ef5", "bcb15f821479b4d5772bd0ca866c00ad5f926e3580720659cc80d39c9d09802a", "c775e7b757ede630cd0aa1113bd102661ab38829ca52a6422ab782862f268646", "d11ede0b14412afbf51764fc7b876a52f79d036958b1f0fdd1c884e56ed19f7e", "d368c2ac7ffd516dbffabad074c106c35074d22950b198d678dfff1f9af5676d", "d58d736c7a967fb5f307951932734f8b0594725faa5011dbb66a8c538e635fb6", "daaad6e5604e8e17bd9f108d91e26afe6281dac8fda0091040a7a6d7bd9b43b5", "dc71e742d453ba0320f5797cf44f181b8e946cb48a59baa090c740c6f72b338b", "ded6a687514227ff822d40bd397f30f5ae9132487ad6c846599131c740d784f0", "e0bc60c82713f64ef8a57c0c40d02ce24fd0141d5cc3086259c19b1e62a62bea", "e13bf746f67fbbee5df6926e86cad5ec6a2cc305643d3d849b1bda1ba4f85062", "e4ad93ca07acb8d908a3aa41e920ea4f4ef4f26e7f86cf8291c5db289780a5ae", "e52d2f1e2cc1aa77ec4e2dfdaec4d91d4b67165fd7fae39891905604f305c390", "e82827b00b2ca8620beb37f879778c082b292a52270390cff35b6fe3157f4e8b", "e8afa7f6d5bb22186fd4df4e060fe4c04b621fc428718d741dbf71e9e3e02395", "e8f56862d74ef5599af4eeca73924bfa44a6773a497af0c29c48e18729ba6ff0", "e9a63a4eb15738ae85cd416221c8fcc4ccc0018fac91335b42eaa016c76e87f9", "e9cee71ab932fde863338d08be4de9dfe39ea049bdafb342ce659ec5450b69ae", "eaa2bded32cc585d3f37c5319abe8890ad28a697ed66d5823f10536cc9c0fdb9", "ebf3250f6599351b5ba71ba9edef6f0ee616e0cf1fa1be0179492dc7d7b72218", "ed2befb11499489e2570cb053f774b8ed93e89eddab3f78867a2a5f32c58845e", "ed45d626b07112a8a501d9672f3b92796a6754b8d8d9cb4c617fec9774889220", "ed8779a2222dc578f2cffbf308411b41381a94ef25801f9dfbe04746ea0944cd", "edc6e9fd91117fcccdd0612fd64ef7e754b3cf20349b9fc2da693f6ed82544a2", "ee79976c9380d5e337fc1c095ece8c8f22f91f306ceeb161fa51fecede2c4ba1", "ef797c8118f02dfb649607dd5d3f8c7623048c9c063d532cc95c5ed7a898a64f", "ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f", "f1744bd60c12f50c269f3be4e11535908b1f24b1884381ff17d1545848650939", "f1e63b01d18c48e5f981fd02cafe0ec858aba54799b54b3001968bf902407db3", "f28cf07320954d0a14981019274ff20ec77d9a34da8dfec04a476661eb314d31", "f4864820574f2b4b174d6be78e1f6995a38d0463e80c2bf7c0a661a99e280bbd", "fbfb386efea67e816f2dda0a8c94a98eb203757aebb3f55f183755a192d44467", "fc613b4dfd6736a7bd268c8a0e74ed0d1c04a959f59dd74ef2874983fd443fc9", "fcc3a23fc7232cc89c7cb0f23d8774fefb73d7dc2ab22e6a1b6b8b202b4dcc91", "ff06535ac1029cca2fc2b86ac7355a7b4e0b8d839fc76b51d30833f4e1347ddc"]);

export const TOTAL_BASE_LOCAL = HASHES_SENHAS_COMUNS.size;

async function sha256Hex(texto) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(texto),
  );
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function estaNaBaseLocal(senha) {
  for (const variante of new Set([senha, senha.toLowerCase()])) {
    if (HASHES_SENHAS_COMUNS.has(await sha256Hex(variante))) return true;
  }
  return false;
}

/* Arredondamento "half even" do Python (round), para a nota e as
   entropias baterem com o motor original nos casos de fronteira. */
function arredondarPython(x) {
  const piso = Math.floor(x);
  const fracao = x - piso;
  if (fracao > 0.5) return piso + 1;
  if (fracao < 0.5) return piso;
  return piso % 2 === 0 ? piso : piso + 1;
}
const arredondar1 = (x) => arredondarPython(x * 10) / 10;

const caracteres = (texto) => [...texto]; // code points, como len() do Python

function semAcento(texto) {
  return texto.normalize("NFKD").replace(/\p{M}/gu, "");
}

function normalizar(senha) {
  const base = semAcento(senha.toLowerCase());
  return caracteres(base).map((c) => LEET[c] ?? c).join("");
}

function alfabeto(senha) {
  const chars = caracteres(senha);
  const classes = {
    minusculas: chars.some((c) => /\p{Ll}/u.test(c)),
    maiusculas: chars.some((c) => /\p{Lu}/u.test(c)),
    digitos: chars.some((c) => /\p{Nd}/u.test(c)),
    simbolos: chars.some((c) => !/[\p{L}\p{N}]/u.test(c) && !/\s/u.test(c)),
    espacos: chars.some((c) => /\s/u.test(c)),
    outros_unicode: chars.some((c) => c.codePointAt(0) > 127),
  };
  let tamanho = 0;
  if (classes.minusculas) tamanho += 26;
  if (classes.maiusculas) tamanho += 26;
  if (classes.digitos) tamanho += 10;
  if (classes.simbolos) tamanho += 33;
  if (classes.espacos) tamanho += 1;
  if (classes.outros_unicode) tamanho += 50;
  return [Math.max(tamanho, 1), classes];
}

function maiorSequencia(senha) {
  const s = caracteres(senha.toLowerCase());
  let maior = 1;
  let atual = 1;
  let direcao = 0;
  for (let i = 1; i < s.length; i++) {
    const anterior = s[i - 1];
    const atualC = s[i];
    if (/[\p{L}\p{N}]/u.test(anterior) && /[\p{L}\p{N}]/u.test(atualC)) {
      const diff = atualC.codePointAt(0) - anterior.codePointAt(0);
      if ((diff === 1 || diff === -1) && diff === direcao) {
        atual += 1;
      } else if (diff === 1 || diff === -1) {
        atual = 2;
        direcao = diff;
      } else {
        atual = 1;
        direcao = 0;
      }
    } else {
      atual = 1;
      direcao = 0;
    }
    maior = Math.max(maior, atual);
  }
  return maior;
}

function maiorTeclado(senha) {
  const s = semAcento(senha.toLowerCase());
  let maior = 0;
  for (const fileira of FILEIRAS_TECLADO) {
    for (const base of [fileira, [...fileira].reverse().join("")]) {
      for (let inicio = 0; inicio < base.length; inicio++) {
        for (let fim = inicio + 4; fim <= base.length; fim++) {
          if (s.includes(base.slice(inicio, fim))) {
            maior = Math.max(maior, fim - inicio);
          }
        }
      }
    }
  }
  return maior;
}

function repeticao(senha) {
  const chars = caracteres(senha);
  let maior = 1;
  let atual = 1;
  for (let i = 1; i < chars.length; i++) {
    atual = chars[i] === chars[i - 1] ? atual + 1 : 1;
    maior = Math.max(maior, atual);
  }
  let periodo = 0;
  for (let p = 1; p < 5; p++) {
    if (chars.length >= p * 3) {
      const bloco = chars.slice(0, p);
      const repetido = Array.from(
        { length: chars.length },
        (_, i) => bloco[i % p],
      );
      if (repetido.join("") === senha) {
        periodo = p;
        break;
      }
    }
  }
  return [maior, periodo];
}

function temData(senha) {
  const digitos = senha.replace(/\D/g, "");
  if (/\b(0?[1-9]|[12]\d|3[01])[/.\-](0?[1-9]|1[0-2])[/.\-]((?:19|20)\d{2}|\d{2})\b/.test(senha)) {
    return "data completa com separador (dia/mês/ano)";
  }
  for (const m of senha.matchAll(/\d{8}/g)) {
    const t = m[0];
    const dia = Number(t.slice(0, 2));
    const mes = Number(t.slice(2, 4));
    const ano = Number(t.slice(4));
    const ano2 = Number(t.slice(0, 4));
    const mes2 = Number(t.slice(4, 6));
    const dia2 = Number(t.slice(6));
    if (dia >= 1 && dia <= 31 && mes >= 1 && mes <= 12 && ano >= 1900 && ano <= 2099) {
      return "data colada no formato dia+mês+ano";
    }
    if (ano2 >= 1900 && ano2 <= 2099 && mes2 >= 1 && mes2 <= 12 && dia2 >= 1 && dia2 <= 31) {
      return "data colada no formato ano+mês+dia";
    }
  }
  for (const m of senha.matchAll(/(?<!\d)\d{6}(?!\d)/g)) {
    const t = m[0];
    const dia = Number(t.slice(0, 2));
    const mes = Number(t.slice(2, 4));
    if (dia >= 1 && dia <= 31 && mes >= 1 && mes <= 12 && digitos.length <= 8) {
      return "possível data curta (dia+mês+ano de 2 dígitos)";
    }
  }
  if (/(?<!\d)(19[5-9]\d|20[0-2]\d)(?!\d)/.test(senha)) {
    return "ano plausível (nascimento, formatura etc.)";
  }
  return null;
}

function palavrasEncontradas(normalizada) {
  const letras = normalizada.replace(/[^a-z]/g, "");
  const achadas = PALAVRAS.filter(
    (palavra) => palavra.length >= 4 && letras.includes(palavra),
  );
  return [...new Set(achadas)].sort((a, b) => b.length - a.length).slice(0, 3);
}

function formatarTempo(segundos) {
  if (segundos < 1) return "instantâneo (menos de 1 segundo)";
  const ano = 365.25 * 24 * 3600;
  if (segundos > 13.8e9 * ano) return "mais que a idade do universo";
  const faixas = [
    [60, 1, "segundo", "segundos"],
    [3600, 60, "minuto", "minutos"],
    [24 * 3600, 3600, "hora", "horas"],
    [ano, 24 * 3600, "dia", "dias"],
    [100 * ano, ano, "ano", "anos"],
    [1000 * ano, 100 * ano, "século", "séculos"],
    [1e6 * ano, 1000 * ano, "milênio", "milênios"],
    [1e9 * ano, 1e6 * ano, "milhão de anos", "milhões de anos"],
    [Infinity, 1e9 * ano, "bilhão de anos", "bilhões de anos"],
  ];
  for (const [teto, divisor, singular, plural] of faixas) {
    if (segundos < teto) {
      const n = Math.max(1, arredondarPython(segundos / divisor));
      const texto = String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ".");
      return `cerca de ${texto} ${n === 1 ? singular : plural}`;
    }
  }
  return "mais que a idade do universo";
}

function classificar(pontuacao) {
  if (pontuacao < 20) return "Muito fraca";
  if (pontuacao < 40) return "Fraca";
  if (pontuacao < 60) return "Razoável";
  if (pontuacao < 80) return "Forte";
  return "Excelente";
}

function sugestoes(senha, classes, achados, naBase) {
  const codigos = new Set(achados.map((a) => a.codigo));
  const lista = [];
  if (naBase) {
    lista.push(
      "Troque esta senha em todos os lugares onde ela é usada — ela é " +
        "conhecida e testada automaticamente.",
    );
  }
  if (caracteres(senha).length < 12) {
    lista.push(
      "Aumente para pelo menos 12–16 caracteres, ou use uma frase-senha " +
        "de 4–5 palavras sem relação entre si.",
    );
  }
  if (codigos.has("sequencia") || codigos.has("teclado")) {
    lista.push("Quebre sequências e passeios pelo teclado: eles não contam como aleatoriedade.");
  }
  if (codigos.has("repeticao") || codigos.has("padrao_repetido") || codigos.has("pouca_variedade")) {
    lista.push("Evite repetir caractere/bloco; cada posição deve trazer algo novo.");
  }
  if (codigos.has("data")) {
    lista.push("Tire datas e anos pessoais (nascimento, formatura, aniversário).");
  }
  if (
    codigos.has("palavra_dicionario") ||
    codigos.has("substituicao_previsivel") ||
    codigos.has("estrutura_previsivel")
  ) {
    lista.push(
      "Palavra comum + número/símbolo no fim (mesmo com @ e 0 no lugar de " +
        "letras) continua previsível — prefira frase longa ou senha gerada.",
    );
  }
  if (!classes.maiusculas || !classes.digitos || !classes.simbolos) {
    const faltando = [];
    if (!classes.maiusculas) faltando.push("maiúsculas");
    if (!classes.digitos) faltando.push("dígitos");
    if (!classes.simbolos) faltando.push("símbolos");
    lista.push(
      "Misturar " + faltando.join(", ") + " ajuda, mas comprimento ajuda mais.",
    );
  }
  if (!lista.length) {
    lista.push(
      "Boa senha. Mantenha ela única por serviço e guarde num gerenciador de senhas.",
    );
  } else {
    lista.push("Use uma senha única por serviço e um gerenciador de senhas.");
    lista.push("Ative a verificação em duas etapas onde der — ela cobre até senha vazada.");
  }
  return lista;
}

export async function analisar(senha) {
  if (!senha) throw new Error("senha vazia");
  const comprimento = caracteres(senha).length;
  if (comprimento > COMPRIMENTO_MAXIMO) {
    throw new Error(`senha acima de ${COMPRIMENTO_MAXIMO} caracteres`);
  }

  const achados = [];
  const registrar = (codigo, titulo, detalhe, severidade, penalidade_bits) => {
    achados.push({ codigo, titulo, detalhe, severidade, penalidade_bits });
  };

  const [tamanhoAlfabeto, classes] = alfabeto(senha);
  const entropiaBruta = comprimento * Math.log2(tamanhoAlfabeto);
  let penalidades = 0;
  let tetoPontuacao = 100;

  // 1) Base local demonstrativa (hash, calculado aqui no navegador)
  const naBase = await estaNaBaseLocal(senha);
  if (naBase) {
    registrar(
      "senha_comum_base_local",
      "Senha conhecida na base local",
      "Esta senha (ou a mesma em minúsculas) está na lista local " +
        "demonstrativa de senhas comuns. É das primeiras que um atacante testa.",
      "critica",
      40,
    );
    penalidades += 40;
    tetoPontuacao = Math.min(tetoPontuacao, 10);
  }

  // 2) Comprimento
  if (comprimento < 8) {
    registrar(
      "muito_curta",
      "Muito curta",
      `Tem ${comprimento} caracteres; abaixo de 8 o espaço de busca é pequeno demais.`,
      "alta",
      12,
    );
    penalidades += 12;
    tetoPontuacao = Math.min(tetoPontuacao, 25);
  } else if (comprimento < 12) {
    registrar(
      "curta",
      "Curta para os padrões atuais",
      `Tem ${comprimento} caracteres; 12+ (ou uma frase-senha) é o recomendado.`,
      "media",
      5,
    );
    penalidades += 5;
  }

  // 3) Classes / composição
  const chars = caracteres(senha);
  if (chars.every((c) => /\p{Nd}/u.test(c))) {
    registrar(
      "so_digitos",
      "Só dígitos",
      "Senha só de números tem alfabeto de 10 símbolos — fácil de varrer.",
      "alta",
      14,
    );
    penalidades += 14;
    tetoPontuacao = Math.min(tetoPontuacao, 30);
  } else if (
    chars.every((c) => /\p{L}/u.test(c)) &&
    chars.some((c) => /\p{Ll}/u.test(c)) &&
    !chars.some((c) => /\p{Lu}|\p{Lt}/u.test(c))
  ) {
    registrar(
      "so_minusculas",
      "Só letras minúsculas",
      "Sem maiúsculas, dígitos ou símbolos, o alfabeto fica pequeno.",
      "media",
      6,
    );
    penalidades += 6;
  }

  // 4) Sequências (abc, 1234, 4321)
  const seq = maiorSequencia(senha);
  if (seq >= 4) {
    const pen = Math.min(6 + (seq - 4) * 3, 20);
    registrar(
      "sequencia",
      "Sequência previsível",
      `Contém uma sequência crescente/decrescente de ${seq} caracteres ` +
        "(tipo a-b-c ou 1-2-3), que programas de quebra testam cedo.",
      seq >= 6 ? "alta" : "media",
      pen,
    );
    penalidades += pen;
  }

  // 5) Teclado (qwerty, asdf, 1qaz)
  const tec = maiorTeclado(senha);
  if (tec >= 4) {
    const pen = Math.min(6 + (tec - 4) * 3, 20);
    registrar(
      "teclado",
      "Passeio pelo teclado",
      `Contém ${tec} caracteres vizinhos no teclado (fileira ou coluna). ` +
        "Parece aleatório, mas está nas listas de ataque.",
      tec >= 6 ? "alta" : "media",
      pen,
    );
    penalidades += pen;
  }

  // 6) Repetições
  const [corrida, periodo] = repeticao(senha);
  if (periodo) {
    registrar(
      "padrao_repetido",
      "Padrão repetido",
      `A senha é a repetição de um bloco de ${periodo} caractere(s) — ` +
        "o tamanho real de busca é o do bloco, não o da senha inteira.",
      "alta",
      18,
    );
    penalidades += 18;
    tetoPontuacao = Math.min(tetoPontuacao, periodo === 1 ? 15 : 30);
  } else if (corrida >= 3) {
    const pen = Math.min(4 + (corrida - 3) * 2, 14);
    registrar(
      "repeticao",
      "Caractere repetido",
      `O mesmo caractere se repete ${corrida} vezes seguidas.`,
      "media",
      pen,
    );
    penalidades += pen;
  }

  // 7) Datas / anos
  const data = temData(senha);
  if (data) {
    const pen = data.includes("completa") || data.includes("colada") ? 22 : 14;
    registrar(
      "data",
      "Data ou ano na senha",
      `Contém ${data}. Datas pessoais são das primeiras tentativas ` +
        "de quem conhece (ou pesquisa) você.",
      "alta",
      pen,
    );
    penalidades += pen;
  }

  // 8) Palavras de dicionário + leet
  const normalizada = normalizar(senha);
  const palavras = palavrasEncontradas(normalizada);
  const usouLeet =
    /[a-zA-Z][0-9@$][a-zA-Z]/.test(senha) || /[a-zA-Z][@$][0-9]/.test(senha);
  if (palavras.length) {
    const letras = normalizada.replace(/[^a-z]/g, "");
    const cobertura = palavras[0].length / Math.max(letras.length, 1);
    let pen = Math.min(10 + 4 * (palavras.length - 1), 22);
    if (cobertura >= 0.6) pen += 6;
    registrar(
      "palavra_dicionario",
      "Palavra conhecida dentro da senha",
      "Contém palavra(s) comum(ns) de dicionário/nome/time. Ataques de " +
        "dicionário testam essas palavras com variações automáticas.",
      "alta",
      pen,
    );
    penalidades += pen;
    if (usouLeet) {
      registrar(
        "substituicao_previsivel",
        "Substituição previsível (leet)",
        "Trocar letra por símbolo/número parecido (@ por a, 0 por o, " +
          "3 por e...) não engana programa de quebra: ele desfaz a troca.",
        "media",
        8,
      );
      penalidades += 8;
    }
  }

  // 9) Estrutura previsível: palavra + dígitos/símbolo no fim
  if (
    /^[A-Z][a-z]+[0-9]{1,4}[!@#$%&*.\-_]?$/.test(senha) ||
    /^[a-z]+[0-9]{1,4}[!@#$%&*.\-_]?$/.test(senha)
  ) {
    registrar(
      "estrutura_previsivel",
      "Estrutura clássica previsível",
      "Formato palavra + número no fim (com ou sem símbolo) é o molde " +
        "mais testado em ataques com regras de variação.",
      "media",
      10,
    );
    penalidades += 10;
  }

  // 10) Pouca variedade de caracteres distintos
  const distintos = new Set(chars).size;
  if (comprimento >= 8 && distintos <= 4) {
    registrar(
      "pouca_variedade",
      "Pouquíssimos caracteres distintos",
      `Só ${distintos} caracteres diferentes em ${comprimento} posições.`,
      "alta",
      12,
    );
    penalidades += 12;
  }

  // 11) Frase-senha: entropia por palavra, não por caractere
  const ehFrase =
    /^[A-Za-zÀ-ÿ]{2,}(?:[-_. ][A-Za-zÀ-ÿ]{2,}){2,}(?:[-_. ]?\d{1,4})?[!@#$%&*?]?\d?$/.test(
      senha,
    );
  let entropiaFrase = null;
  if (ehFrase) {
    const nPalavras = (senha.match(/[A-Za-zÀ-ÿ]{2,}/g) ?? []).length;
    entropiaFrase = nPalavras * 11;
    if (chars.some((c) => /\p{Nd}/u.test(c))) entropiaFrase += 6;
    if (
      chars.some(
        (c) => !/[\p{L}\p{N}]/u.test(c) && !/\s/u.test(c) && !"-_.".includes(c),
      )
    ) {
      entropiaFrase += 3;
    }
    if (palavras.length) {
      entropiaFrase = Math.max(entropiaFrase - 15, 10);
    }
    registrar(
      "frase_senha",
      "Frase-senha detectada",
      `${nPalavras} palavras separadas: a força vem do número de ` +
        "palavras sorteadas, não do comprimento total. 5+ palavras é o ideal.",
      "info",
      0,
    );
  }

  // Tetos combinados
  const codigos = new Set(achados.map((a) => a.codigo));
  if (codigos.has("palavra_dicionario") && codigos.has("estrutura_previsivel")) {
    tetoPontuacao = Math.min(tetoPontuacao, 35);
  }
  if (codigos.has("palavra_dicionario") && codigos.has("data")) {
    tetoPontuacao = Math.min(tetoPontuacao, 40);
  }
  if (codigos.has("palavra_dicionario") && codigos.has("substituicao_previsivel")) {
    tetoPontuacao = Math.min(tetoPontuacao, 45);
  }

  let entropiaEfetiva = Math.max(entropiaBruta - penalidades, 1.0);
  if (periodo) {
    entropiaEfetiva = Math.min(
      entropiaEfetiva,
      periodo * Math.log2(tamanhoAlfabeto) + 4,
    );
  }
  if (entropiaFrase !== null) {
    entropiaEfetiva = Math.min(entropiaEfetiva, entropiaFrase);
  }
  if (naBase) {
    entropiaEfetiva = Math.min(entropiaEfetiva, 12.0);
  }
  if (tetoPontuacao < 100) {
    const limiteBits = -60 * Math.log(1 - tetoPontuacao / 100) + 6;
    entropiaEfetiva = Math.max(Math.min(entropiaEfetiva, limiteBits), 1.0);
  }

  let pontuacao = arredondarPython(100 * (1 - Math.exp(-entropiaEfetiva / 60)));
  pontuacao = Math.max(0, Math.min(pontuacao, tetoPontuacao, 100));

  const cenarios = CENARIOS_QUEBRA.map((c) => {
    const expoente = Math.min(entropiaEfetiva - 1, 900);
    const segundos = 2.0 ** expoente / c.tentativas_por_segundo;
    return {
      codigo: c.codigo,
      rotulo: c.rotulo,
      descricao: c.descricao,
      tentativas_por_segundo: c.tentativas_por_segundo,
      tempo_texto: formatarTempo(segundos),
      segundos_aproximados: segundos < 1e18 ? segundos : null,
    };
  });

  return {
    pontuacao,
    classificacao: classificar(pontuacao),
    comprimento,
    caracteres_distintos: distintos,
    classes,
    tamanho_alfabeto_estimado: tamanhoAlfabeto,
    entropia_bruta_bits: arredondar1(entropiaBruta),
    entropia_efetiva_bits: arredondar1(entropiaEfetiva),
    na_base_local: naBase,
    total_base_local: TOTAL_BASE_LOCAL,
    achados,
    cenarios_quebra: cenarios,
    sugestoes: sugestoes(senha, classes, achados, naBase),
    aviso_base_local:
      "A base local é demonstrativa (senhas comuns clássicas). Não estar " +
      "nela NÃO prova que a senha nunca vazou.",
  };
}

/* ---------------------------------------------------------------------------
   Gerador local (crypto.getRandomValues = fonte criptográfica do navegador,
   equivalente ao `secrets` do Python). Sorteio sem viés por rejeição.
   --------------------------------------------------------------------------- */
function sortearAbaixoDe(n) {
  const limite = Math.floor(0x100000000 / n) * n;
  const buffer = new Uint32Array(1);
  do {
    crypto.getRandomValues(buffer);
  } while (buffer[0] >= limite);
  return buffer[0] % n;
}
const escolher = (opcoes) => opcoes[sortearAbaixoDe(opcoes.length)];

export function gerarSenha({
  tipo = "senha",
  comprimento = 20,
  palavras = 5,
  com_simbolos = true,
  com_digitos = true,
  separador = "-",
} = {}) {
  if (tipo === "frase") {
    if (!(palavras >= 3 && palavras <= 10)) {
      throw new Error("frase-senha deve ter de 3 a 10 palavras");
    }
    if (!["-", "_", ".", " "].includes(separador)) {
      throw new Error("separador inválido");
    }
    const escolhidas = Array.from({ length: palavras }, () =>
      escolher(PALAVRAS_FRASE),
    );
    const frase = escolhidas.join(separador);
    let entropia = palavras * Math.log2(PALAVRAS_FRASE.length);
    let extras = "";
    if (com_digitos) {
      extras += String(sortearAbaixoDe(90) + 10);
      entropia += Math.log2(90);
    }
    if (com_simbolos) {
      extras += escolher("!@#$%&*?");
      entropia += Math.log2(8);
    }
    return {
      tipo: "frase",
      senha_gerada: frase + (extras ? separador + extras : ""),
      entropia_estimada_bits: arredondar1(entropia),
      detalhe:
        `${palavras} palavras sorteadas de uma lista de ${PALAVRAS_FRASE.length}` +
        (extras ? " + número e símbolo" : ""),
    };
  }

  if (tipo !== "senha") {
    throw new Error("tipo deve ser 'senha' ou 'frase'");
  }
  if (!(comprimento >= 8 && comprimento <= 64)) {
    throw new Error("comprimento deve ficar entre 8 e 64");
  }

  const minusculas = "abcdefghijklmnopqrstuvwxyz";
  const maiusculas = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const digitos = "0123456789";
  const simbolos = "!@#$%&*()-_=+[]{}<>?";
  let alfabetoGerador = minusculas + maiusculas;
  const obrigatorios = [escolher(minusculas), escolher(maiusculas)];
  if (com_digitos) {
    alfabetoGerador += digitos;
    obrigatorios.push(escolher(digitos));
  }
  if (com_simbolos) {
    alfabetoGerador += simbolos;
    obrigatorios.push(escolher(simbolos));
  }
  const resto = Array.from(
    { length: comprimento - obrigatorios.length },
    () => escolher(alfabetoGerador),
  );
  const caracteresGerados = [...obrigatorios, ...resto];
  // embaralha com fonte criptográfica (Fisher-Yates)
  for (let i = caracteresGerados.length - 1; i > 0; i--) {
    const j = sortearAbaixoDe(i + 1);
    [caracteresGerados[i], caracteresGerados[j]] = [
      caracteresGerados[j],
      caracteresGerados[i],
    ];
  }
  return {
    tipo: "senha",
    senha_gerada: caracteresGerados.join(""),
    entropia_estimada_bits: arredondar1(
      comprimento * Math.log2(alfabetoGerador.length),
    ),
    detalhe: `${comprimento} caracteres de um alfabeto de ${alfabetoGerador.length} símbolos`,
  };
}
